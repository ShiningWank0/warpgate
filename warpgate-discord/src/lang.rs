//! Every text the bot shows people in Discord, in each language of
//! `discord.language`. Audit events, log lines, stored records (such as a
//! request's deny reason) and button custom IDs are not here: they stay in
//! English.

use warpgate_common::chat_approval_policy::ChatRefusal;
use warpgate_common::chat_messages;

chat_messages! {
    // Names in place of a missing object
    DeletedUser => "deleted user", "削除済みユーザー";
    DeletedTarget => "deleted target", "削除済みターゲット";
    DeletedDecider => "a deleted user", "削除済みユーザー";
    AutomaticApproval => "automatic approval", "自動承認";
    UnknownEvent => "unknown", "不明";
    Agent => "{user} (agent)", "{user}（エージェント）";

    // Durations
    Permanent => "permanent", "無期限";
    Minutes => "{n} min", "{n} 分";
    Seconds => "{n} s", "{n} 秒";
    NotLimited => "not limited", "制限なし";

    // Ticket requests
    RequestTitle => "**Access request** from {who}", "**アクセス申請**（申請者：{who}）";
    TargetLine => "Target: {target}", "ターゲット：{target}";
    DurationLine => "Duration: {duration}", "期間：{duration}";
    ReasonLine => "Reason: {reason}", "理由：{reason}";
    GrantLine => "Operations: {ops}", "操作：{ops}";
    RequestLine => "Request: `{id}`", "申請 ID：`{id}`";
    ApproveButton => "Approve", "承認";
    DenyButton => "Deny", "却下";
    DecideInAdmin => "Decide in the Warpgate admin interface ({refusal}).",
        "Warpgate の管理画面で承認・却下してください（{refusal}）。";
    RequestThread => "request {id}", "申請 {id}";
    ApprovedTitle => "**Request approved**: {who} → {target} ({duration})",
        "**申請が承認されました**：{who} → {target}（{duration}）";
    DeniedTitle => "**Request denied**: {who} → {target} ({duration})",
        "**申請が却下されました**：{who} → {target}（{duration}）";
    DecidedBy => "Decided by {by}", "決定した人：{by}";
    ExpiredTitle => "**Ticket expired**: {who} → {target}", "**チケットの期限切れ**：{who} → {target}";

    // Alerts and reports
    AlertTitle => "**Security alert**: {event}", "**セキュリティアラート**：{event}";
    UserLine => "User: {user}", "ユーザー：{user}";
    LogEntryLine => "Log entry: `{id}`", "ログ ID：`{id}`";
    ReportTitle => "**Agent report** [{severity}] {title}", "**エージェントレポート** [{severity}] {title}";
    AgentLine => "Agent: {agent}", "エージェント：{agent}";
    ReportLine => "Report: `{id}`", "レポート ID：`{id}`";
    ReportThread => "report {id}", "レポート {id}";

    // Answers to a button press (only the presser sees them)
    NotOurs => "Not something Warpgate handles.", "Warpgate が扱う操作ではありません。";
    CouldNotProcess => "Warpgate could not process this; decide in the admin interface.",
        "Warpgate で処理できませんでした。管理画面で承認・却下してください。";
    UnknownPresser => "Could not tell who pressed the button.", "ボタンを押した人を特定できませんでした。";
    NoSuchRequest => "This request no longer exists.", "この申請はもう存在しません。";
    NotDone => "Not done: {reason}.", "実行しませんでした：{reason}。";
    Approved => "Approved request {id}.", "申請 {id} を承認しました。";
    Denied => "Denied request {id}.", "申請 {id} を却下しました。";

    // Why a request cannot be decided in Discord
    RefusedDisabled => "chat approval is off", "チャットでの承認は無効です";
    RefusedTargetNotListed => "this target is not enabled for chat approval",
        "このターゲットはチャットでの承認の対象外です";
    RefusedPermanent => "permanent access is decided in Warpgate only",
        "無期限のアクセスは Warpgate の管理画面でのみ承認・却下できます";
    RefusedRoleHoldersOnly => "this target is limited to role holders",
        "このターゲットはロールを持つユーザーに限られています";
    RefusedElevated => "requests for operations are not decided in this chat",
        "操作の申請は、このチャットでは承認・却下しません";
    RefusedNoDuration => "the request has no time limit", "申請に期間の指定がありません";
    RefusedTooLong => "the requested duration is over the chat approval limit",
        "申請された期間がチャットでの承認の上限を超えています";
    RefusedNotPending => "the request was already decided", "申請はすでに承認または却下されています";
    RefusedUnlinked => "your Discord account is not linked to a Warpgate user",
        "Discord アカウントが Warpgate ユーザーに紐付けられていません";
    RefusedNoPermission => "your Warpgate user may not decide requests",
        "Warpgate ユーザーに申請を承認・却下する権限がありません";
    RefusedOwnRequest => "you cannot decide your own request", "自分の申請は承認・却下できません";
}

pub const fn refusal(refusal: ChatRefusal) -> Msg {
    match refusal {
        ChatRefusal::Disabled => Msg::RefusedDisabled,
        ChatRefusal::TargetNotListed => Msg::RefusedTargetNotListed,
        ChatRefusal::Permanent => Msg::RefusedPermanent,
        ChatRefusal::RoleHoldersOnly => Msg::RefusedRoleHoldersOnly,
        ChatRefusal::Elevated => Msg::RefusedElevated,
        ChatRefusal::NoDuration => Msg::RefusedNoDuration,
        ChatRefusal::TooLong => Msg::RefusedTooLong,
        ChatRefusal::NotPending => Msg::RefusedNotPending,
        ChatRefusal::UnlinkedDecider => Msg::RefusedUnlinked,
        ChatRefusal::NoPermission => Msg::RefusedNoPermission,
        ChatRefusal::OwnRequest => Msg::RefusedOwnRequest,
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
