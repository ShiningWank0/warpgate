//! Every text the app shows people in Slack, in each language of
//! `slack.language`. Audit events, log lines, stored records (such as a
//! request's deny reason) and button action IDs and values are not here:
//! they stay in English.

use warpgate_common::chat_approval_policy::ChatRefusal;
use warpgate_common::chat_messages;

use crate::press::Refusal;

chat_messages! {
    // Names in place of a missing object
    DeletedUser => "deleted user", "削除済みユーザー";
    DeletedTarget => "deleted target", "削除済みターゲット";
    DeletedRole => "deleted role", "削除済みロール";
    DeletedDecider => "a deleted user", "削除済みユーザー";
    AutomaticApproval => "automatic approval", "自動承認";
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
    PendingNotice => "Warpgate: access request {id}", "Warpgate：アクセス申請 {id}";
    ApprovedNotice => "Warpgate: request approved {id}", "Warpgate：申請 {id} が承認されました";
    DeniedNotice => "Warpgate: request denied {id}", "Warpgate：申請 {id} が却下されました";
    RequesterLine => "Requester: {who}", "申請者：{who}";
    TargetLine => "Target: {target}", "ターゲット：{target}";
    RoleLine => "Role: {role}", "ロール：{role}";
    DurationLine => "Duration: {duration}", "期間：{duration}";
    ReasonLine => "Reason: {reason}", "理由：{reason}";
    RequestLine => "Request: {id}", "申請 ID：{id}";
    DecidedByLine => "Decided by: {by}", "決定した人：{by}";
    DenyReasonLine => "Deny reason: {reason}", "却下の理由：{reason}";
    ApproveButton => "Approve", "承認";
    DenyButton => "Deny", "却下";
    DecideInAdmin => "Decide in the Warpgate admin interface ({refusal}).",
        "Warpgate の管理画面で承認・却下してください（{refusal}）。";
    OpenInWarpgate => "Open in Warpgate", "Warpgate で開く";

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
    RefusedHeavierThanShown => "the request changed: its role now allows more than the message showed; look at the updated message and press again",
        "申請の内容が変わりました。ロールが表示より強い権限になっています。更新されたメッセージを確認して、もう一度押してください";
    RefusedNotPending => "the request was already decided", "申請はすでに承認または却下されています";
    RefusedUnlinked => "your Slack account is not linked to a Warpgate user",
        "Slack アカウントが Warpgate ユーザーに紐付けられていません";
    RefusedNoPermission => "your Warpgate user may not decide requests",
        "Warpgate ユーザーに申請を承認・却下する権限がありません";
    RefusedOwnRequest => "you cannot decide your own request", "自分の申請は承認・却下できません";
}

pub const fn policy_refusal(refusal: ChatRefusal) -> Msg {
    match refusal {
        ChatRefusal::Disabled => Msg::RefusedDisabled,
        ChatRefusal::Permanent => Msg::RefusedPermanent,
        ChatRefusal::NoDuration => Msg::RefusedNoDuration,
        ChatRefusal::NotPending => Msg::RefusedNotPending,
        ChatRefusal::UnlinkedDecider => Msg::RefusedUnlinked,
        ChatRefusal::NoPermission => Msg::RefusedNoPermission,
        ChatRefusal::OwnRequest => Msg::RefusedOwnRequest,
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
        Refusal::HeavierThanShown => Msg::RefusedHeavierThanShown,
        Refusal::Policy(r) => policy_refusal(r),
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
