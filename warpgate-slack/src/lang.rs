//! Every text the app shows people in Slack, in each language of
//! `slack.language`. Audit events, log lines, stored records (such as a
//! request's deny reason) and button action IDs and values are not here:
//! they stay in English.

use warpgate_common::chat_approval_policy::{CancelRefusal, ChatRefusal, LoginRefusal};
use warpgate_common::chat_messages;

use crate::press::Refusal;

chat_messages! {
    // Names in place of a missing object
    DeletedUser => "deleted user", "削除済みユーザー";
    DeletedTarget => "deleted target", "削除済みターゲット";
    DeletedRole => "deleted role", "削除済みロール";
    DeletedDecider => "a deleted user", "削除済みユーザー";
    AutomaticApproval => "automatic approval", "自動承認";
    AutomaticExpiry => "automatic expiry (not decided in time)", "期限切れによる自動却下（期限内に判断されませんでした）";
    Agent => "{user} (agent)", "{user}（エージェント）";

    // Durations
    Permanent => "permanent", "無期限";
    Minutes => "{n} min", "{n} 分";
    Seconds => "{n} s", "{n} 秒";
    NotLimited => "not limited", "制限なし";

    // The request's message
    PendingTitle => "Access request", "アクセス申請";
    ApprovedTitle => "Request approved", "申請が承認されました";
    DeniedTitle => "Request denied", "申請が却下されました";
    CancelledTitle => "Approval cancelled", "承認を取り消しました";
    PendingNotice => "Warpgate: access request {id}", "Warpgate：アクセス申請 {id}";
    ApprovedNotice => "Warpgate: request approved {id}", "Warpgate：申請 {id} が承認されました";
    DeniedNotice => "Warpgate: request denied {id}", "Warpgate：申請 {id} が却下されました";
    CancelledNotice => "Warpgate: approval of request {id} cancelled",
        "Warpgate：申請 {id} の承認を取り消しました";
    RequesterLine => "Requester: {who}", "申請者：{who}";
    TargetLine => "Target: {target}", "ターゲット：{target}";
    RoleLine => "Role: {role}", "ロール：{role}";
    DurationLine => "Duration: {duration}", "期間：{duration}";
    ReasonLine => "Reason: {reason}", "理由：{reason}";
    RequestLine => "Request: {id}", "申請 ID：{id}";
    DecidedByLine => "Decided by: {by}", "決定した人：{by}";
    DenyReasonLine => "Deny reason: {reason}", "却下の理由：{reason}";
    NewTargetsLine => "New targets: {targets}", "新たに使えるターゲット：{targets}";
    ReachableTargetsLine => "Already reachable: {targets}", "すでに使えるターゲット：{targets}";
    NoTargetsLine => "Targets: none", "ターゲット：なし";
    MoreTargets => "+{n} more", "ほか {n} 件";
    RunsLine => "Runs: {what}; secrets {secrets}", "実行できるもの：{what}／シークレット：{secrets}";
    AnyCommand => "any command", "任意のコマンド";
    RegisteredCommands => "{n} registered commands (listed in the reply)",
        "登録コマンド {n} 件（返信に一覧）";
    NoCommands => "no commands", "コマンドなし";
    NotMasked => "not masked", "マスクなし";
    Masked => "masked", "マスクあり";
    RoleDescriptionLine => "Role description: {text}", "ロールの説明：{text}";
    ReplyTitle => "Commands of role {role}, request {id} ({part}/{parts})",
        "申請 {id} のロール {role} のコマンド（{part}/{parts}）";
    ReplyTargetsTitle => "Targets ({n}):", "ターゲット（{n} 件）：";
    ReplyCommandsTitle => "Commands:", "コマンド：";
    ReplyFallback => "Commands of request {id} ({part}/{parts})", "申請 {id} のコマンド（{part}/{parts}）";
    ReplyAnyCommand => "No restriction: any command may run on the role's targets.",
        "制限なし：ロールのターゲットで任意のコマンドを実行できます。";
    ReplyNoCommands => "No commands: the role allows nothing on its targets.",
        "コマンドなし：ロールのターゲットでは何も実行できません。";
    ReplyBroken => "{name}: the definition does not parse; it runs nothing",
        "{name}：定義を解釈できないため、何も実行しません";
    ApproveButton => "Approve", "承認";
    DenyButton => "Deny", "却下";
    DecideInAdmin => "Decide in the Warpgate admin interface ({refusal}).",
        "Warpgate の管理画面で承認・却下してください（{refusal}）。";
    OpenInWarpgate => "Open in Warpgate", "Warpgate で開く";

    // A login waiting for its browser approval
    LoginPendingTitle => "Login approval", "ログインの承認";
    LoginApprovedTitle => "Login approved", "ログインを承認しました";
    LoginRejectedTitle => "Login rejected", "ログインを拒否しました";
    LoginEndedTitle => "Login approval closed", "ログインの承認依頼は終了しました";
    LoginCancelledTitle => "Login approval cancelled", "ログインの承認を取り消しました";
    LoginPendingNotice => "Warpgate: login approval requested", "Warpgate：ログインの承認依頼";
    LoginApprovedNotice => "Warpgate: login approved", "Warpgate：ログインを承認しました";
    LoginRejectedNotice => "Warpgate: login rejected", "Warpgate：ログインを拒否しました";
    LoginEndedNotice => "Warpgate: login approval closed", "Warpgate：ログインの承認依頼は終了しました";
    LoginCancelledNotice => "Warpgate: login approval cancelled", "Warpgate：ログインの承認を取り消しました";
    ProtocolLine => "Protocol: {protocol}", "プロトコル：{protocol}";
    AddressLine => "From: {address}", "接続元：{address}";
    UnknownAddress => "unknown", "不明";
    KeyLine => "Security key: {key}", "セキュリティキー：{key}";
    RequestedAtLine => "Requested: {time}", "依頼の時刻：{time}";
    LoginEndedLine => "No decision: cancelled or expired", "決定なし（取り消しまたは期限切れ）";
    UnknownDecider => "unknown", "不明";
    LoginHint => "Approve only if the user gave you this key. It admits this one connection only.",
        "利用者から伝えられたキーと一致するときだけ承認してください。承認はこの 1 回の接続だけに効きます。";
    RejectButton => "Reject", "拒否";

    // The reply with the Cancel button under an approved request or login
    CancelReplyNotice => "Warpgate: approval of request {id}", "Warpgate：申請 {id} の承認";
    LoginCancelReplyNotice => "Warpgate: login approval", "Warpgate：ログインの承認";
    CancelOpen => "Approved. Cancelling ends the role this approval granted now and closes the sessions that need it.",
        "承認済みです。取り消すと、この承認で付与したロールをすぐに終了し、それが必要なセッションを閉じます。";
    LoginCancelOpen => "Approved. Cancelling closes this connection and ends any reuse of this approval.",
        "承認済みです。取り消すと、この接続を閉じ、この承認の再利用も止めます。";
    CancelButton => "Cancel approval", "承認を取り消す";
    CancelConfirmTitle => "Cancel this approval?", "この承認を取り消しますか？";
    CancelConfirmText => "The role this approval granted ends now, and the sessions that need it close.",
        "この承認で付与したロールはすぐに終了し、それが必要なセッションは閉じます。";
    LoginCancelConfirmText => "This connection closes now, and the approval is not reused.",
        "この接続はすぐに閉じ、承認は再利用されなくなります。";
    CancelConfirmYes => "Cancel approval", "取り消す";
    CancelConfirmNo => "Keep", "取り消さない";
    CancelledLine => "Cancelled by {by} at {time}", "{by} が {time} に取り消しました";
    CancelledByAdmin => "an administrator", "管理者";
    RoleKeptLine => "The role stays in force another way.", "ロールは別の付与によって引き続き有効です。";
    CancelEnded => "Ended: nothing is left to cancel.", "終了しました。取り消すものはありません。";

    // Security alerts and agent report notices (output only)
    UnknownEvent => "unknown", "不明";
    AlertTitle => "Security alert: attempt refused", "セキュリティアラート：拒否された試み";
    AlertNotice => "Warpgate: security alert {id}", "Warpgate：セキュリティアラート {id}";
    EventLine => "Event: {event}", "イベント：{event}";
    DetailLine => "Details: {text}", "詳細：{text}";
    UserLine => "User: {user}", "ユーザー：{user}";
    LogEntryLine => "Log entry: {id}", "ログ ID：{id}";
    ReportTitle => "Agent report", "エージェントレポート";
    ReportNotice => "Warpgate: agent report {id}", "Warpgate：エージェントレポート {id}";
    TitleLine => "Title: {title}", "タイトル：{title}";
    SeverityLine => "Severity: {severity}", "重要度：{severity}";
    AgentLine => "Agent: {agent}", "エージェント：{agent}";
    ReportLine => "Report: {id}", "レポート ID：{id}";

    // Answers to a button press (only the presser sees them)
    CouldNotProcess => "Warpgate could not process this; decide in the admin interface.",
        "Warpgate で処理できませんでした。管理画面で承認・却下してください。";
    NotDone => "Not done: {reason}.", "実行しませんでした：{reason}。";
    Approved => "Approved request {id}.", "申請 {id} を承認しました。";
    Denied => "Denied request {id}.", "申請 {id} を却下しました。";
    LoginApproved => "Login approved.", "ログインを承認しました。";
    LoginRejected => "Login rejected.", "ログインを拒否しました。";
    CancelDone => "Cancelled the approval of request {id}.", "申請 {id} の承認を取り消しました。";
    CancelDoneKept => "Cancelled the approval of request {id}; the role stays in force another way.",
        "申請 {id} の承認を取り消しました。ロールは別の付与によって引き続き有効です。";
    LoginCancelDone => "Cancelled the login approval.", "ログインの承認を取り消しました。";

    // Why a press is refused
    RefusedNotOurs => "this button is not one Warpgate handles",
        "Warpgate が扱うボタンではありません";
    RefusedWrongApp => "this button belongs to another app", "別のアプリのボタンです";
    RefusedWrongWorkspace => "requests are decided in another workspace",
        "申請の承認・却下は別のワークスペースで行います";
    RefusedWrongChannel => "requests are decided in another channel",
        "申請の承認・却下は別のチャンネルで行います";
    RefusedWrongMessage => "this is not the message posted for the request",
        "この申請のために投稿したメッセージではありません";
    RefusedNoSuchRequest => "the request no longer exists", "申請はもう存在しません";
    RefusedDisabled => "chat approval is off", "チャットでの承認は無効です";
    RefusedPermanent => "permanent access is decided in Warpgate only",
        "無期限のアクセスは Warpgate の管理画面でのみ承認・却下できます";
    RefusedNoDuration => "the request has no time limit", "申請に期間の指定がありません";
    RefusedCannotApprove => "the request can no longer be approved (the role is not requestable, the requester no longer qualifies, or it is for a target)",
        "この申請はもう承認できません（ロールが申請の対象外になった、申請者が条件を満たさなくなった、またはターゲットへの申請です）";
    RefusedExpired => "the request has expired: it was not decided in time",
        "この申請は期限切れです。期限内に判断されませんでした";
    RefusedHeavierThanShown => "the request changed: its role now allows more than the message showed; look at the updated message and press again",
        "申請の内容が変わりました。ロールが表示より強い権限になっています。更新されたメッセージを確認して、もう一度押してください";
    RefusedChangedSinceShown => "the request changed: the role is not what the message showed; look at the updated message and press again",
        "申請の内容が変わりました。ロールがメッセージの表示と違います。更新されたメッセージを確認して、もう一度押してください";
    RefusedNotPending => "the request was already decided", "申請はすでに承認または却下されています";
    RefusedUnlinked => "your Slack account is not linked to a Warpgate user",
        "Slack アカウントが Warpgate ユーザーに紐付けられていません";
    RefusedNoPermission => "your Warpgate user may not decide requests",
        "Warpgate ユーザーに申請を承認・却下する権限がありません";
    RefusedNoSuchLogin => "the login request no longer exists",
        "ログインの承認依頼はもう存在しません";
    RefusedLoginDisabled => "login approval in Slack is off", "Slack でのログインの承認は無効です";
    RefusedLoginNotPending => "the login was already decided or has ended",
        "このログインはすでに決定済みか、終了しています";
    RefusedLoginNotReady => "the login still needs other credentials",
        "このログインにはまだ他の認証が必要です";
    RefusedLoginAgent => "agent logins are not approved in Slack",
        "エージェントのログインは Slack では承認できません";
    RefusedNoSessionPermission => "your Warpgate user may not approve sessions",
        "Warpgate ユーザーにセッションを承認する権限がありません";
    RefusedAlreadyCancelled => "the approval was already cancelled", "承認はすでに取り消されています";
    RefusedApprovalEnded => "the approval has already ended", "承認はすでに終了しています";
    RefusedNoSuchApproval => "the approval no longer exists", "承認はもう存在しません";
}

pub const fn policy_refusal(refusal: ChatRefusal) -> Msg {
    match refusal {
        ChatRefusal::Disabled => Msg::RefusedDisabled,
        ChatRefusal::Permanent => Msg::RefusedPermanent,
        ChatRefusal::NoDuration => Msg::RefusedNoDuration,
        ChatRefusal::NotPending => Msg::RefusedNotPending,
        ChatRefusal::UnlinkedDecider => Msg::RefusedUnlinked,
        ChatRefusal::NoPermission => Msg::RefusedNoPermission,
    }
}

pub const fn login_refusal(refusal: LoginRefusal) -> Msg {
    match refusal {
        LoginRefusal::Disabled => Msg::RefusedLoginDisabled,
        LoginRefusal::NotPending => Msg::RefusedLoginNotPending,
        LoginRefusal::NotReady => Msg::RefusedLoginNotReady,
        LoginRefusal::Agent => Msg::RefusedLoginAgent,
        LoginRefusal::UnlinkedDecider => Msg::RefusedUnlinked,
        LoginRefusal::NoPermission => Msg::RefusedNoSessionPermission,
    }
}

/// A Cancel press refused; `login` for a login's approval
pub const fn cancel_refusal(refusal: CancelRefusal, login: bool) -> Msg {
    match refusal {
        CancelRefusal::Disabled if login => Msg::RefusedLoginDisabled,
        CancelRefusal::Disabled => Msg::RefusedDisabled,
        CancelRefusal::NotApproved => Msg::RefusedAlreadyCancelled,
        CancelRefusal::Ended => Msg::RefusedApprovalEnded,
        CancelRefusal::UnlinkedDecider => Msg::RefusedUnlinked,
        CancelRefusal::NoPermission if login => Msg::RefusedNoSessionPermission,
        CancelRefusal::NoPermission => Msg::RefusedNoPermission,
    }
}

pub const fn refusal(refusal: Refusal) -> Msg {
    match refusal {
        Refusal::NotOurs => Msg::RefusedNotOurs,
        Refusal::WrongApp => Msg::RefusedWrongApp,
        Refusal::WrongWorkspace => Msg::RefusedWrongWorkspace,
        Refusal::WrongChannel => Msg::RefusedWrongChannel,
        Refusal::WrongMessage => Msg::RefusedWrongMessage,
        Refusal::NoSuchRequest => Msg::RefusedNoSuchRequest,
        Refusal::CannotApprove => Msg::RefusedCannotApprove,
        Refusal::Expired => Msg::RefusedExpired,
        Refusal::HeavierThanShown => Msg::RefusedHeavierThanShown,
        Refusal::ChangedSinceShown => Msg::RefusedChangedSinceShown,
        Refusal::Policy(r) => policy_refusal(r),
        Refusal::NoSuchLogin => Msg::RefusedNoSuchLogin,
        Refusal::Login(r) => login_refusal(r),
        Refusal::NoSuchApproval => Msg::RefusedNoSuchApproval,
        Refusal::Cancel(r) => cancel_refusal(r, false),
        Refusal::LoginCancel(r) => cancel_refusal(r, true),
    }
}

#[cfg(test)]
mod tests {
    use warpgate_common::ChatLanguage;
    use warpgate_common::chat_text::check_table;

    use super::*;

    #[test]
    fn every_message_in_every_language() {
        let table: Vec<_> = Msg::ALL
            .iter()
            .map(|m| {
                (
                    format!("{m:?}"),
                    m.text(ChatLanguage::En),
                    m.text(ChatLanguage::Ja),
                )
            })
            .collect();
        assert_eq!(check_table(&table), Vec::<String>::new());
    }
}
