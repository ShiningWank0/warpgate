use std::fmt::Debug;

use bytes::Bytes;
use russh::keys::PublicKey;
use russh::server::{Auth, ChannelOpenHandle, Handle, Msg, Session};
use russh::{Channel, ChannelId, ChannelOpenFailure, Pty, Sig};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tracing::*;
use warpgate_common::Secret;
use warpgate_common::ssh_channel_policy::{SshChannelKind, classify_subsystem};

use super::refusal_notice::RefusalNotice;
use crate::common::{PtyRequest, ServerChannelId};
use crate::{DirectTCPIPParams, X11Request};

pub struct HandleWrapper(pub Handle);

impl Debug for HandleWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HandleWrapper")
    }
}

/// Carries a channel-open reply handle into the session event loop so the
/// confirmation is sent from the same task that writes channel data, keeping
/// `CHANNEL_OPEN_CONFIRMATION` ahead of the target's first bytes (#2328).
pub struct ChannelOpenHandleWrapper(pub ChannelOpenHandle);

impl Debug for ChannelOpenHandleWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ChannelOpenHandleWrapper")
    }
}

/// The reply to an exec, shell or subsystem request: success or failure,
/// and with a failure optionally a fixed notice for the client's stderr
/// (see [`RequestAnswer::answer`] for how a refusal with a notice ends)
#[derive(Debug)]
pub struct RequestReply {
    accepted: oneshot::Sender<bool>,
    notice: Option<oneshot::Sender<&'static RefusalNotice>>,
}

/// The handler's side of a [`RequestReply`]
pub struct RequestAnswer {
    accepted: oneshot::Receiver<bool>,
    notice: oneshot::Receiver<&'static RefusalNotice>,
}

impl RequestReply {
    pub fn channel() -> (Self, RequestAnswer) {
        let (accepted, accepted_rx) = oneshot::channel();
        let (notice, notice_rx) = oneshot::channel();
        (
            Self {
                accepted,
                notice: Some(notice),
            },
            RequestAnswer {
                accepted: accepted_rx,
                notice: notice_rx,
            },
        )
    }

    pub fn send(self, accepted: bool) -> Result<(), bool> {
        self.accepted.send(accepted)
    }

    /// Refuses the request with `notice` on the client's stderr
    pub fn refuse_with(self, notice: &'static RefusalNotice) -> Result<(), bool> {
        if let Some(sender) = self.notice {
            let _ = sender.send(notice);
        }
        self.accepted.send(false)
    }
}

#[cfg(test)]
impl From<oneshot::Sender<bool>> for RequestReply {
    fn from(accepted: oneshot::Sender<bool>) -> Self {
        Self {
            accepted,
            notice: None,
        }
    }
}

impl RequestAnswer {
    /// Waits for the session's decision and answers the client. A dropped
    /// reply is a failure.
    ///
    /// A refusal with a notice is not answered with a channel failure:
    /// OpenSSH frees the channel on the failure without writing out the
    /// stderr it has buffered for it, so the notice would never be shown.
    /// Instead the request is acknowledged and the channel ends at once with
    /// the notice on its stderr and exit status 255 (what ssh itself exits
    /// with when a request fails). Nothing is started: the session never
    /// passes the refused request on to the target, and the channel closes
    /// here, before the client can send anything more on it
    async fn answer(self, channel: ChannelId, session: &mut Session) -> Result<(), anyhow::Error> {
        if self.accepted.await.unwrap_or(false) {
            session.channel_success(channel)?;
        } else if let Ok(notice) = self.notice.await {
            session.channel_success(channel)?;
            session.extended_data(channel, 1, notice.line().into_bytes())?;
            session.exit_status_request(channel, REFUSED_EXIT_STATUS)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }
}

/// The exit status a channel ends with when its request was refused with a
/// notice
pub const REFUSED_EXIT_STATUS: u32 = 255;

#[derive(Debug)]
pub enum ServerHandlerEvent {
    Authenticated(HandleWrapper),
    ChannelOpenSession(ServerChannelId, ChannelOpenHandleWrapper),
    SubsystemRequest(ServerChannelId, String, RequestReply),
    PtyRequest(ServerChannelId, PtyRequest, oneshot::Sender<bool>),
    ShellRequest(ServerChannelId, RequestReply),
    AuthPublicKey(Secret<String>, PublicKey, oneshot::Sender<Auth>),
    AuthPublicKeyOffer(Secret<String>, PublicKey, oneshot::Sender<Auth>),
    AuthPassword(Secret<String>, Secret<String>, oneshot::Sender<Auth>),
    AuthKeyboardInteractive(Secret<String>, Vec<Secret<String>>, oneshot::Sender<Auth>),
    Data(ServerChannelId, Bytes, oneshot::Sender<()>),
    ExtendedData(ServerChannelId, Bytes, u32, oneshot::Sender<()>),
    ChannelClose(ServerChannelId, oneshot::Sender<()>),
    ChannelEof(ServerChannelId, oneshot::Sender<()>),
    WindowChangeRequest(ServerChannelId, PtyRequest, oneshot::Sender<()>),
    Signal(ServerChannelId, Sig, oneshot::Sender<()>),
    ExecRequest(ServerChannelId, Bytes, RequestReply),
    ChannelOpenDirectTcpIp(ServerChannelId, DirectTCPIPParams, ChannelOpenHandleWrapper),
    ChannelOpenDirectStreamlocal(ServerChannelId, String, ChannelOpenHandleWrapper),
    EnvRequest(ServerChannelId, String, String, oneshot::Sender<()>),
    X11Request(ServerChannelId, X11Request, oneshot::Sender<bool>),
    TcpIpForward(String, u32, oneshot::Sender<bool>),
    CancelTcpIpForward(String, u32, oneshot::Sender<bool>),
    StreamlocalForward(String, oneshot::Sender<bool>),
    CancelStreamlocalForward(String, oneshot::Sender<bool>),
    AgentForward(ServerChannelId, oneshot::Sender<bool>),
    Disconnect,
}

impl ServerHandlerEvent {
    /// The already-open channel this event refers to, if any.
    /// Channel open events establish new channels and are not included.
    ///
    /// Deliberately a total match: event deferral during pending channel
    /// opens keys off this (#1459), so a new variant must explicitly decide
    /// whether it names a channel rather than silently defaulting to "no".
    pub(crate) const fn existing_channel(&self) -> Option<ServerChannelId> {
        match self {
            Self::SubsystemRequest(channel, ..)
            | Self::PtyRequest(channel, ..)
            | Self::ShellRequest(channel, ..)
            | Self::Data(channel, ..)
            | Self::ExtendedData(channel, ..)
            | Self::ChannelClose(channel, ..)
            | Self::ChannelEof(channel, ..)
            | Self::WindowChangeRequest(channel, ..)
            | Self::Signal(channel, ..)
            | Self::ExecRequest(channel, ..)
            | Self::EnvRequest(channel, ..)
            | Self::X11Request(channel, ..)
            | Self::AgentForward(channel, ..) => Some(*channel),
            Self::Authenticated(_)
            | Self::ChannelOpenSession(..)
            | Self::AuthPublicKey(..)
            | Self::AuthPublicKeyOffer(..)
            | Self::AuthPassword(..)
            | Self::AuthKeyboardInteractive(..)
            | Self::ChannelOpenDirectTcpIp(..)
            | Self::ChannelOpenDirectStreamlocal(..)
            | Self::TcpIpForward(..)
            | Self::CancelTcpIpForward(..)
            | Self::StreamlocalForward(..)
            | Self::CancelStreamlocalForward(..)
            | Self::Disconnect => None,
        }
    }
}

impl ServerHandlerEvent {
    /// The channel policy kind this event asks the target for, if the policy
    /// governs it.
    ///
    /// A total match for the same reason as [`Self::existing_channel`]: a new
    /// variant must decide whether the policy governs it. Requests russh
    /// does not hand to the handler (unknown channel types and requests) are
    /// refused by russh itself and never reach the target.
    pub(crate) fn policy_kind(&self) -> Option<SshChannelKind> {
        match self {
            Self::SubsystemRequest(_, name, _) => Some(classify_subsystem(name)),
            Self::PtyRequest(..) => Some(SshChannelKind::Pty),
            Self::ShellRequest(..) => Some(SshChannelKind::Shell),
            Self::ExecRequest(..) => Some(SshChannelKind::Exec),
            Self::ChannelOpenDirectTcpIp(..) => Some(SshChannelKind::LocalPortForward),
            Self::ChannelOpenDirectStreamlocal(..) => Some(SshChannelKind::LocalSocketForward),
            Self::X11Request(..) => Some(SshChannelKind::X11Forward),
            Self::TcpIpForward(..) | Self::CancelTcpIpForward(..) => {
                Some(SshChannelKind::RemotePortForward)
            }
            Self::StreamlocalForward(..) | Self::CancelStreamlocalForward(..) => {
                Some(SshChannelKind::RemoteSocketForward)
            }
            Self::AgentForward(..) => Some(SshChannelKind::AgentForward),
            // A session channel is only a container; what runs in it is
            // decided by the requests above
            Self::ChannelOpenSession(..)
            | Self::Authenticated(_)
            | Self::AuthPublicKey(..)
            | Self::AuthPublicKeyOffer(..)
            | Self::AuthPassword(..)
            | Self::AuthKeyboardInteractive(..)
            | Self::Data(..)
            | Self::ExtendedData(..)
            | Self::ChannelClose(..)
            | Self::ChannelEof(..)
            | Self::WindowChangeRequest(..)
            | Self::Signal(..)
            | Self::EnvRequest(..)
            | Self::Disconnect => None,
        }
    }

    /// The command of an exec request, for the audit trail of a refusal
    pub(crate) fn exec_command(&self) -> Option<String> {
        match self {
            Self::ExecRequest(_, data, _) => Some(String::from_utf8_lossy(data).into_owned()),
            _ => None,
        }
    }

    /// Answer the client with a normal SSH failure: a channel failure,
    /// a request failure or a refused channel open
    pub(crate) async fn refuse(self) {
        match self {
            Self::SubsystemRequest(_, _, reply)
            | Self::ShellRequest(_, reply)
            | Self::ExecRequest(_, _, reply) => {
                let _ = reply.send(false);
            }
            Self::PtyRequest(_, _, reply)
            | Self::X11Request(_, _, reply)
            | Self::TcpIpForward(_, _, reply)
            | Self::CancelTcpIpForward(_, _, reply)
            | Self::StreamlocalForward(_, reply)
            | Self::CancelStreamlocalForward(_, reply)
            | Self::AgentForward(_, reply) => {
                let _ = reply.send(false);
            }
            Self::ChannelOpenDirectTcpIp(_, _, open)
            | Self::ChannelOpenDirectStreamlocal(_, _, open)
            | Self::ChannelOpenSession(_, open) => {
                open.0
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }
            Self::AuthPublicKey(_, _, reply)
            | Self::AuthPublicKeyOffer(_, _, reply)
            | Self::AuthPassword(_, _, reply)
            | Self::AuthKeyboardInteractive(_, _, reply) => {
                let _ = reply.send(Auth::reject());
            }
            // Nothing to refuse; dropping the reply only releases the handler
            Self::Authenticated(_)
            | Self::Data(..)
            | Self::ExtendedData(..)
            | Self::ChannelClose(..)
            | Self::ChannelEof(..)
            | Self::WindowChangeRequest(..)
            | Self::Signal(..)
            | Self::EnvRequest(..)
            | Self::Disconnect => {}
        }
    }

    /// [`Self::refuse`], with `notice` on the client's stderr where the
    /// request has a channel to carry it (exec, shell, subsystem)
    pub(crate) async fn refuse_with(self, notice: &'static RefusalNotice) {
        match self {
            Self::SubsystemRequest(_, _, reply)
            | Self::ShellRequest(_, reply)
            | Self::ExecRequest(_, _, reply) => {
                let _ = reply.refuse_with(notice);
            }
            other => other.refuse().await,
        }
    }
}

pub struct ServerHandler {
    pub event_tx: UnboundedSender<ServerHandlerEvent>,
    /// Optional custom banner shown to the client during authentication.
    pub banner: Option<String>,
}

#[derive(thiserror::Error, Debug)]
pub enum ServerHandlerError {
    #[error("channel disconnected")]
    ChannelSend,
}

impl ServerHandler {
    fn send_event(&self, event: ServerHandlerEvent) -> Result<(), ServerHandlerError> {
        self.event_tx
            .send(event)
            .map_err(|_| ServerHandlerError::ChannelSend)
    }
}

impl russh::server::Handler for ServerHandler {
    type Error = anyhow::Error;

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        Ok(self.banner.clone())
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        let handle = session.handle();
        self.send_event(ServerHandlerEvent::Authenticated(HandleWrapper(handle)))?;
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.send_event(ServerHandlerEvent::ChannelOpenSession(
            ServerChannelId(channel.id()),
            ChannelOpenHandleWrapper(reply),
        ))?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let name = name.to_string();
        let (tx, rx) = RequestReply::channel();

        self.send_event(ServerHandlerEvent::SubsystemRequest(
            ServerChannelId(channel),
            name,
            tx,
        ))?;

        rx.answer(channel, session).await
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let term = term.to_string();
        let modes = modes
            .iter()
            .take_while(|x| (x.0 as u8) > 0 && (x.0 as u8) < 160)
            .map(Clone::clone)
            .collect();

        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::PtyRequest(
            ServerChannelId(channel),
            PtyRequest {
                term,
                col_width,
                row_height,
                pix_width,
                pix_height,
                modes,
            },
            tx,
        ))?;

        // A dropped reply is a session that ended mid-request, not a refusal;
        // only an explicit `false` from the channel policy fails the request
        if rx.await.unwrap_or(true) {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let (tx, rx) = RequestReply::channel();

        self.send_event(ServerHandlerEvent::ShellRequest(
            ServerChannelId(channel),
            tx,
        ))?;

        rx.answer(channel, session).await
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        let user = Secret::new(user.to_string());
        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::AuthPublicKeyOffer(
            user,
            offer.public_key.clone(),
            tx,
        ))?;

        Ok(rx.await.unwrap_or_else(|_| Auth::reject()))
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let user = Secret::new(user.to_string());
        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::AuthPublicKey(
            user,
            key.public_key.clone(),
            tx,
        ))?;

        let result = rx.await.unwrap_or(Auth::UnsupportedMethod);
        Ok(result)
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let user = Secret::new(user.to_string());
        let password = Secret::new(password.to_string());

        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::AuthPassword(user, password, tx))?;

        let result = rx.await.unwrap_or(Auth::UnsupportedMethod);
        Ok(result)
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let user = Secret::new(user.to_string());
        let response = response.map_or_default(|response| {
            response
                .filter_map(|b| String::from_utf8(b.to_vec()).ok())
                .map(Secret::new)
                .collect::<Vec<_>>()
        });

        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::AuthKeyboardInteractive(
            user, response, tx,
        ))?;

        let result = rx.await.unwrap_or(Auth::UnsupportedMethod);
        Ok(result)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel = ServerChannelId(channel);
        let data = Bytes::from(data.to_vec());

        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::Data(channel, data, tx))?;

        let _ = rx.await;
        Ok(())
    }

    async fn extended_data(
        &mut self,
        channel: ChannelId,
        code: u32,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel = ServerChannelId(channel);
        let data = Bytes::from(data.to_vec());
        let (tx, rx) = oneshot::channel();

        self.send_event(ServerHandlerEvent::ExtendedData(channel, data, code, tx))?;
        let _ = rx.await;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel = ServerChannelId(channel);
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::ChannelClose(channel, tx))?;
        let _ = rx.await;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::WindowChangeRequest(
            ServerChannelId(channel),
            PtyRequest {
                term: "".into(),
                col_width,
                row_height,
                pix_width,
                pix_height,
                modes: vec![],
            },
            tx,
        ))?;
        let _ = rx.await;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel = ServerChannelId(channel);
        let (tx, rx) = oneshot::channel();

        self.event_tx
            .send(ServerHandlerEvent::ChannelEof(channel, tx))
            .map_err(|_| ServerHandlerError::ChannelSend)?;

        let _ = rx.await;
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal_name: russh::Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::Signal(
            ServerChannelId(channel),
            signal_name,
            tx,
        ))?;
        let _ = rx.await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let data = Bytes::from(data.to_vec());
        let (tx, rx) = RequestReply::channel();
        self.send_event(ServerHandlerEvent::ExecRequest(
            ServerChannelId(channel),
            data,
            tx,
        ))?;

        rx.answer(channel, session).await
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let variable_name = variable_name.to_string();
        let variable_value = variable_value.to_string();
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::EnvRequest(
            ServerChannelId(channel),
            variable_name,
            variable_value,
            tx,
        ))?;
        let _ = rx.await;
        session.channel_success(channel)?;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let host_to_connect = host_to_connect.to_string();
        let originator_address = originator_address.to_string();
        self.send_event(ServerHandlerEvent::ChannelOpenDirectTcpIp(
            ServerChannelId(channel.id()),
            DirectTCPIPParams {
                host_to_connect,
                port_to_connect,
                originator_address,
                originator_port,
            },
            ChannelOpenHandleWrapper(reply),
        ))?;
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        channel: Channel<Msg>,
        socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let socket_path = socket_path.to_string();
        self.send_event(ServerHandlerEvent::ChannelOpenDirectStreamlocal(
            ServerChannelId(channel.id()),
            socket_path,
            ChannelOpenHandleWrapper(reply),
        ))?;
        Ok(())
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        single_conection: bool,
        x11_auth_protocol: &str,
        x11_auth_cookie: &str,
        x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let x11_auth_protocol = x11_auth_protocol.to_string();
        let x11_auth_cookie = x11_auth_cookie.to_string();
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::X11Request(
            ServerChannelId(channel),
            X11Request {
                single_conection,
                x11_auth_protocol,
                x11_auth_cookie,
                x11_screen_number,
            },
            tx,
        ))?;
        // One reply, from here: the target is asked without want_reply. A
        // request refused by the channel policy gets a failure.
        if rx.await == Ok(false) {
            session.channel_failure(channel)?;
        } else {
            session.channel_success(channel)?;
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let address = address.to_string();
        let port = *port;
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::TcpIpForward(address, port, tx))?;
        let allowed = rx.await.unwrap_or(false);
        if allowed {
            session.request_success();
        } else {
            session.request_failure();
        }
        Ok(allowed)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let address = address.to_string();
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::CancelTcpIpForward(address, port, tx))?;
        let allowed = rx.await.unwrap_or(false);
        if allowed {
            session.request_success();
        } else {
            session.request_failure();
        }
        Ok(allowed)
    }

    async fn streamlocal_forward(
        &mut self,
        socket_path: &str,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let socket_path = socket_path.to_string();
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::StreamlocalForward(socket_path, tx))?;
        let allowed = rx.await.unwrap_or(false);
        if allowed {
            session.request_success();
        } else {
            session.request_failure();
        }
        Ok(allowed)
    }

    async fn cancel_streamlocal_forward(
        &mut self,
        socket_path: &str,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let socket_path = socket_path.to_string();
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::CancelStreamlocalForward(
            socket_path,
            tx,
        ))?;
        let allowed = rx.await.unwrap_or(false);
        if allowed {
            session.request_success();
        } else {
            session.request_failure();
        }
        Ok(allowed)
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let (tx, rx) = oneshot::channel();
        self.send_event(ServerHandlerEvent::AgentForward(
            ServerChannelId(channel),
            tx,
        ))?;
        Ok(rx.await.unwrap_or(false))
    }
}

impl Drop for ServerHandler {
    fn drop(&mut self) {
        debug!("Dropped");
        let _ = self.event_tx.send(ServerHandlerEvent::Disconnect);
    }
}

impl Debug for ServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ServerHandler")
    }
}

#[cfg(test)]
mod tests {
    use russh::ChannelId;
    use russh::keys::ssh_encoding::{Decode, Decoder};
    use tokio::sync::oneshot;

    use super::*;

    #[allow(clippy::unwrap_used)]
    fn channel() -> ServerChannelId {
        // russh's ChannelId has no public constructor
        ServerChannelId(ChannelId::decode(&mut Decoder::new(&[0, 0, 0, 7][..]).unwrap()).unwrap())
    }

    fn pty() -> PtyRequest {
        PtyRequest {
            term: "xterm".into(),
            col_width: 80,
            row_height: 24,
            pix_width: 0,
            pix_height: 0,
            modes: vec![],
        }
    }

    fn x11() -> X11Request {
        X11Request {
            single_conection: false,
            x11_auth_protocol: "MIT-MAGIC-COOKIE-1".into(),
            x11_auth_cookie: "00".into(),
            x11_screen_number: 0,
        }
    }

    /// Every request event the policy governs, with the kind it needs and
    /// the receiver of its reply
    fn governed() -> Vec<(ServerHandlerEvent, SshChannelKind, oneshot::Receiver<bool>)> {
        let mut events = vec![];
        let mut add = |make: &dyn Fn(oneshot::Sender<bool>) -> ServerHandlerEvent,
                       kind: SshChannelKind| {
            let (tx, rx) = oneshot::channel();
            events.push((make(tx), kind, rx));
        };
        add(
            &|tx| ServerHandlerEvent::ShellRequest(channel(), tx.into()),
            SshChannelKind::Shell,
        );
        add(
            &|tx| ServerHandlerEvent::ExecRequest(channel(), Bytes::from_static(b"id"), tx.into()),
            SshChannelKind::Exec,
        );
        add(
            &|tx| ServerHandlerEvent::SubsystemRequest(channel(), "sftp".into(), tx.into()),
            SshChannelKind::Sftp,
        );
        add(
            &|tx| ServerHandlerEvent::SubsystemRequest(channel(), "netconf".into(), tx.into()),
            SshChannelKind::OtherSubsystem,
        );
        add(
            &|tx| ServerHandlerEvent::SubsystemRequest(channel(), "SFTP".into(), tx.into()),
            SshChannelKind::Unclassified,
        );
        add(
            &|tx| ServerHandlerEvent::PtyRequest(channel(), pty(), tx),
            SshChannelKind::Pty,
        );
        add(
            &|tx| ServerHandlerEvent::X11Request(channel(), x11(), tx),
            SshChannelKind::X11Forward,
        );
        add(
            &|tx| ServerHandlerEvent::TcpIpForward("0.0.0.0".into(), 8080, tx),
            SshChannelKind::RemotePortForward,
        );
        add(
            &|tx| ServerHandlerEvent::CancelTcpIpForward("0.0.0.0".into(), 8080, tx),
            SshChannelKind::RemotePortForward,
        );
        add(
            &|tx| ServerHandlerEvent::StreamlocalForward("/tmp/s".into(), tx),
            SshChannelKind::RemoteSocketForward,
        );
        add(
            &|tx| ServerHandlerEvent::CancelStreamlocalForward("/tmp/s".into(), tx),
            SshChannelKind::RemoteSocketForward,
        );
        add(
            &|tx| ServerHandlerEvent::AgentForward(channel(), tx),
            SshChannelKind::AgentForward,
        );
        events
    }

    #[test]
    fn each_request_maps_to_its_policy_kind() {
        for (event, kind, _) in governed() {
            assert_eq!(event.policy_kind(), Some(kind), "{event:?}");
        }
    }

    #[tokio::test]
    async fn a_refused_request_gets_a_failure_reply() {
        for (event, _, rx) in governed() {
            let name = format!("{event:?}");
            event.refuse().await;
            assert_eq!(rx.await, Ok(false), "{name}");
        }
    }

    #[tokio::test]
    async fn a_refusal_notice_goes_with_session_channel_requests_only() {
        use crate::server::refusal_notice::CHANNEL_NOT_ALLOWED;

        let (reply, answer) = RequestReply::channel();
        ServerHandlerEvent::ExecRequest(channel(), Bytes::from_static(b"id"), reply)
            .refuse_with(&CHANNEL_NOT_ALLOWED)
            .await;
        assert_eq!(answer.notice.await, Ok(&CHANNEL_NOT_ALLOWED));
        assert_eq!(answer.accepted.await, Ok(false));

        // A plain refusal sends no notice
        let (reply, answer) = RequestReply::channel();
        ServerHandlerEvent::ShellRequest(channel(), reply)
            .refuse()
            .await;
        assert_eq!(answer.accepted.await, Ok(false));
        assert!(answer.notice.await.is_err());

        // A request without a session channel's stderr is refused as before
        let (tx, rx) = oneshot::channel();
        ServerHandlerEvent::PtyRequest(channel(), pty(), tx)
            .refuse_with(&CHANNEL_NOT_ALLOWED)
            .await;
        assert_eq!(rx.await, Ok(false));
    }

    #[test]
    fn channel_data_and_housekeeping_are_not_governed() {
        let (tx, _rx) = oneshot::channel();
        assert_eq!(
            ServerHandlerEvent::Data(channel(), Bytes::new(), tx).policy_kind(),
            None
        );
        let (tx, _rx) = oneshot::channel();
        assert_eq!(
            ServerHandlerEvent::EnvRequest(channel(), "LANG".into(), "C".into(), tx).policy_kind(),
            None
        );
        let (tx, _rx) = oneshot::channel();
        assert_eq!(
            ServerHandlerEvent::WindowChangeRequest(channel(), pty(), tx).policy_kind(),
            None
        );
        assert_eq!(ServerHandlerEvent::Disconnect.policy_kind(), None);
    }

    #[test]
    fn exec_command_is_kept_for_the_audit_trail() {
        let (tx, _rx) = oneshot::channel();
        let event =
            ServerHandlerEvent::ExecRequest(channel(), Bytes::from_static(b"uptime"), tx.into());
        assert_eq!(event.exec_command().as_deref(), Some("uptime"));
    }
}
