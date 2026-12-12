# Slack 連携

Warpgate の中で動く Slack アプリが、ロールの申請を Slack の 1 つのチャンネルに投稿します。保留中の期間付きの申請は、Slack のボタンで承認・却下できます。警報とエージェントの報告の知らせも、種類ごとのチャンネルに投稿できます(Discord 連携と同じ種類です)。

- **Slack は「見る場所・押す場所」です。** 記録の正本は Warpgate にあり、Slack が消えても申請と判断の記録は Warpgate に残ります。
- **Warpgate を外部に公開しません。** Slack の Socket Mode を使い、Warpgate から Slack へ外向きの WebSocket を張るだけです。Slack から Warpgate への受信用 URL(Request URL)は作りません。ボタンの押下も、この外向きの接続で受け取ります。[^socket-mode]
- **外向きの通信先は Slack だけです。** Web API は `https://slack.com/api/` にだけ送ります。WebSocket は、Slack が返した URL が `wss://`、ポート 443、ホスト名が `.slack.com` で終わる場合にだけ接続します。それ以外の URL は拒否してログに残します。
- **既定では無効です。** 設定ファイルで `slack.enabled: true` にしたときだけ動きます。Slack が落ちていても、トークンが無くても、Warpgate 本体と管理画面での承認には影響しません(問題はログに出て、連携だけが止まります)。

## 何が投稿されるか

| 種類 | 投稿先(`slack.channels.*`) | 内容 |
| --- | --- | --- |
| 申請 | `approvals` | 重い申請の印(下記)、申請者(エージェントには「(agent)」、`ja` では「（エージェント）」と表示)、ロール(ロールの申請になる前の申請ではターゲット)、時間(長さだけ。終わる時刻は出さない)、理由、申請 ID、ロールの中身(下記)、管理画面へのリンク。Slack で決定できる申請にだけ「Approve」「Deny」(`ja` では「承認」「却下」)ボタンが付く。付かない申請には「管理画面で決定してください」と理由を添える。続けて、コマンドの一覧をスレッドへの返信で送る(下記) |
| 決定 | `approvals` | 申請が決まると(Slack でも管理画面でも)、同じメッセージを `chat.update` で書き換える。結果、決定した人、却下理由を載せ、ボタンは外す。ロールの中身は残す[^chat-update] |
| 警報 | `alerts` | `alert_events` に挙げた監査イベント(既定は Discord と同じ:チャネルポリシーによる拒否 `SshChannelDenied1`、エージェントの許可外アクセスの拒否、許可外の場所からの認証情報の使用の拒否、期限切れの認証情報の拒否)。断ったボタンの押下(`SlackTicketDecisionRefused1`、`SlackLoginDecisionRefused1`、`SlackApprovalCancelRefused1`)は既定に入っていません。警報にしたいときは、「Alert events」に書き足します。イベント名、内容、ユーザー、ターゲット、ログ ID、管理画面のログへのリンク |
| ログインの承認 | `login_approvals` | ブラウザー承認を待つログイン。承認・拒否のボタン付き(下の「ログインの承認」。既定はオフ) |
| エージェントの報告 | `periodic_checks` / `vulnerabilities` / `work_logs` | 題名、重要度、エージェント、ターゲット、レポート ID、Warpgate 内のリンクだけ。**本文は載せない**(秘密情報が含まれていても Warpgate の外へ出ない) |

**警報は、Warpgate が拒否した(ブロックした)試みの知らせです。許可されたアクセスの知らせではありません。** 警報が届いたとき、その操作は通っていません。(`alert_events` を既定から変えて、拒否以外のイベントを加えた場合は別です。)

- 警報と報告の投稿は**出力だけ**です。ボタンは付けず、Slack から何も読みません(返信やスレッドも記録しません)。必要な権限は申請と同じ `chat:write` だけで、通信先も `https://slack.com/api/` だけです。
- 投稿する文の言語は `slack.language` に従います。
- 有効にした時点より前の出来事は投稿しません。
- 出来事 1 件につき 1 回だけ投稿します。再起動しても、複数ノードでも重複しません。
- ログの保存(「Log storage」)が止まっていた間に記録された警報は、保存が再開してログが書き込まれたときに投稿します。警報をオフにしていた間の出来事は、そのときも投稿しません。
- 同時に送信待ちになっている警報は、出来事が起きた順に投稿します。ただし、失敗して送り直す投稿は、それより新しい警報の後になることがあります。
- チケットの秘密値は Slack に送りません。

### 種類ごとのオン・オフ

- **承認(申請・決定)は、連携が有効な間は常にオンです。** 切ることはできません。そのため、有効にするには `slack.channels.approvals` が必須です。
- **連携を無効にすると、すべての種類が止まります。**
- 承認以外の種類は、`slack.posts` の次のスイッチで 1 つずつ切り替えます。

| スイッチ | 種類 | 投稿先 |
| --- | --- | --- |
| `posts.alerts` | 警報 | `channels.alerts` |
| `posts.periodic_checks` | 定期チェックの報告 | `channels.periodic_checks` |
| `posts.vulnerabilities` | 脆弱性の報告 | `channels.vulnerabilities` |
| `posts.work_logs` | 作業ログの報告 | `channels.work_logs` |
| `posts.login_approvals` | ログインの承認 | `channels.login_approvals` |

- スイッチを書かなければ、投稿先チャンネルを設定した種類はオン、設定していない種類はオフです。ただし `posts.login_approvals` だけは、`true` と書いたときだけオンです(チャンネルを設定しただけではオンになりません)。スイッチができる前の設定ファイルは、書き換えなくてもそれまでと同じに動きます。
- `true` にした種類には、投稿先チャンネルが必須です。ないと設定の確認で断ります(連携が無効の間は、チャンネルを後から入れられるよう断りません)。
- `false` にした種類は、チャンネルを設定していても投稿しません。
- **オンにした種類は、オンにした時点から後の出来事だけを投稿します。** オフの間の出来事を、後からまとめて投稿することはしません。連携全体を無効から有効に戻したときも同じです(承認も含みます)。ログインの承認だけは、オンにした時点でまだ待っている依頼を投稿します(下の「ログインの承認」)。仕組みは「動作の詳細」にあります。

### ロールの中身

ロールの申請のメッセージには、承認すると何ができるようになるかを載せます。

- **ターゲット**: 申請者にとって新しいターゲットと、ほかのロールですでに使えるターゲットに分けて、名前を最初の 5 件まで載せます。残りは「ほか n 件」とし、全部は返信に載せます。
- **実行できるもの**: 「任意のコマンド」か「登録コマンド n 件」の 1 行と、シークレットのマスクの有無。
- **ロールの説明**: 説明があれば載せます。

### コマンドの一覧の返信

申請のメッセージの後に、そのメッセージのスレッドへの返信(`chat.postMessage` の `thread_ts`)として、ロールのターゲットの全部と、登録コマンドが実行するコマンド行を送ります。[^post-message] 権限は `chat:write` のままです。

- コマンド行は、プログラムと引数をそのまま並べ、パラメーターは `{名前}` の形で示します。続く行に、各パラメーターが取れる値(型)を書きます。
- ロールが任意のコマンドを許す場合は、制限がないことを書きます。
- 1 通の本文は section ブロックの上限の 3000 文字に収め、収まらなければ複数の返信に分けます(各返信に「(1/2)」のような番号を付けます)。[^section]
- 返信は投稿とは別に、送信待ちの列に入れて送ります。返信の失敗はログに残して投稿と同じく再試行し、投稿やボタンを妨げません。
- 送った返信は Warpgate に記録します(`slack_replies`)。ロールが変わって書き換えるときは、同じ返信を `chat.update` で編集します。分け方が増えれば返信を足し、減れば余った返信を `chat.delete` で消します(アプリが消せるのは自分のメッセージだけで、権限は `chat:write` のままです)。[^chat-write] 書き換えに失敗したら、ログに残して再試行します。

### 重い申請の印

申請したロールが重いロールの場合、メッセージの最初のブロックと通知の代替テキストの先頭に、次の決まった文を出します。詳細を開かなくても分かるようにするためです。

| `en` | `ja` |
| --- | --- |
| ⚠️ Heavy request | ⚠️ 重い申請 |

印を決めるのはロールが重いかどうかだけで、理由は並べません。「任意のコマンド」か「シークレットのマスクなし」のロールは、自動で重いロールになります。どちらでもないロールは、管理者が手で付けた指定(既定はオフ)で決まります。2 つの設定は、ロールの中身の「Runs:」の行(`ja` では「実行できるもの」)で事実として見せます。以前は印に理由(重いロールに指定・任意のコマンド・シークレットのマスクなし)を並べていました。

「重いロール」の指定は、管理画面のロールのページ(「Heavy role」のスイッチ)か管理 API(`PUT /role/{id}/heavy`)で変えます。変更は監査ログ(`RoleHeavyChanged1`)に残ります。指定は印を出すだけで、何も許可しません。任意のコマンドかマスクなしの間はオフにできず(API は 409 を返します)、スイッチはオンのまま操作できません。2 つとも外すと、手で付けた指定に戻ります。

印は投稿・更新の時点のロールの設定から作ります。管理画面の申請一覧の行にも同じ印を出し、任意のコマンドとシークレットのマスクなしは印とは別に普通の文でも見せます。

### 古いボタンでは承認しない

承認ボタンの値には、投稿の時点で見せたロールの中身の要約(ダイジェスト)を入れてあります。ダイジェストは、ロールの名前と説明、ターゲットの名前とそのうち申請者がすでに使えるもの、コマンドとそのコマンド行、任意のコマンド、シークレットのマスク、重いロールかどうかから作ります(SHA-256 の先頭 128 ビット)。

押された時点のロールがボタンのダイジェストと違えば、承認しません。押した人に「申請の内容が変わりました…」と答え、メッセージと返信を今のロールの中身に書き換えます。書き換えたメッセージのボタンを押すと決定します。この変更の前に投稿したボタン(ダイジェストのないもの)も、同じく承認せずに書き換えます。却下のボタンは、ロールが変わっても使えます。

申請者がすでに使えるターゲットも見せた内容のうちです。たとえば、申請者が別の期間付きのロールで使えていたターゲットは「すでに使える」と表示されます。投稿の後にそのロールの期限が来ると、そのターゲットは新しく使えるようになるものに変わるため、古いボタンは 1 回断られ、投稿が書き換わります。

承認の監査ログ(`TicketApprovalDecided1`)には、メッセージで見せたターゲットの名前とダイジェストを残します。

エージェントや利用者や管理者が書いた文字列(理由、ユーザー名、ロール名と説明、ターゲット名、コマンド行)は、次のように扱います。

- 秘密に見える部分は、セッションの出力と同じ規則で伏せる([シークレットのマスク](secret-masking.md))
- 書式を解釈しない `plain_text` の欄にだけ入れる
- `&` `<` `>` はエスケープし、`@` と `://` は見えない文字で分断する(メンションやリンクにならない)[^formatting]
- 改行や見えない制御文字は取り除き、長さの上限で切る
- 通知に出る代替テキスト(`text`)には、Warpgate が決めた文言と申請 ID だけを入れる
- リンクのプレビュー(unfurl)は出さない[^post-message]

## ボタンの押下を受け付ける条件(既定はすべて不可)

押された時点で、次の **すべて** を満たす場合だけ決定します。どれか 1 つでも欠ければ断ります。

1. Slack からの `block_actions` で、Warpgate のボタン 1 つだけを押したものである。アプリ ID(`api_app_id`)が、接続時に Slack が伝えたこのアプリの ID と一致する[^block-actions][^socket-mode]
2. ワークスペース(`team.id`)が `slack.team_id` と一致する
3. チャンネル(`container.channel_id`)が `slack.channels.approvals` と一致する
4. メッセージ(`container.message_ts`)が、Warpgate がその申請のために投稿したメッセージそのものである
5. 押した人の Slack アカウント(ワークスペース ID とユーザー ID の組)を、管理者が Warpgate のユーザーに紐づけている(本人の自己申告では紐づけられない)。紐づけ先のアカウントが無効にされていれば、紐づけがないものとして断る
6. Discord と同じ判定 `check_chat_decision` を通る。つまり、次のすべてを満たす
   - 期間付きの申請である(ロールの申請になる前の恒久アクセスの申請は不可)
   - 申請がまだ決まっていない
   - 紐づけ先のユーザーが申請を決定する権限(管理ロールの「Ticket requests manage」)を持っている

申請者本人かどうかは問いません。権限を持つ人は、自分の申請も決定できます(管理画面と同じです)。

この判定は I/O のない関数 `warpgate_common::chat_approval_policy::check_chat_decision` にまとめてあり、Kani がすべての入力について性質を確認しています(`security/kani/chat_approval.rs`)。Slack 連携はこの関数をそのまま使います。

決定そのものは、管理画面と同じ関数で行います。まだ決まっていない申請だけを更新するので、2 人が同時に押しても 1 回しか効きません。承認では、管理画面と同じく設定を読み直します(ロールがまだ申請できるか、申請者が条件を満たすか、期間を最大期間で切り詰める)。通らなければ承認せず、押した人に「この申請はもう承認できません」と返します(監査ログの理由は `cannot_approve`)。保留中の申請の有効期限(「Pending requests expire after」)を過ぎた申請も承認せず、「この申請は期限切れです」と返します(理由は `expired`)。期限内に判断されず自動で却下された申請では、決定した人の欄が「automatic expiry (not decided in time)」(`ja` では「期限切れによる自動却下（期限内に判断されませんでした）」)になります。記録された英語の却下理由(`Expired: not decided in time`)の行は出しません。ロールの申請になる前のターゲットへの申請も、無効にされたアカウントの申請も、同じく承認できません(却下はできます)。

断った押下は、押した人にだけ見えるメッセージ(`chat.postEphemeral`)で短く理由を返します。[^ephemeral] ただし、別のワークスペースからの押下には返事をしません(このアプリのトークンでは届かないため)。

**Slack で文字を打って承認・却下する手段はありません。** アプリはメッセージを読む権限を持たず、スレッドの内容も記録しません。押下への返事に `response_url`(`hooks.slack.com`)は使いません。

監査ログには次のものが残ります。

- `TicketApprovalDecided1`: 決定した Warpgate ユーザー、決定した場所(`via` は `slack`)、承認では表示されていた重さ
- `SlackTicketDecision1`: 押した Slack のワークスペース ID とユーザー ID、対応する Warpgate ユーザー
- `SlackTicketDecisionRefused1`: 断った押下と理由(`wrong_app`、`wrong_workspace`、`wrong_channel`、`wrong_message`、`unlinked`、`cannot_approve`、`expired` など)
- `TicketRoleGranted1`: 承認で付与したロールと、その終わる時刻

## ログインの承認

SSH などのログインでブラウザー承認(端末に表示されるセキュリティキーを確かめて承認する方式)を求められたとき、その承認を Slack のボタンでもできるようにします。既定はオフです。

### 設定

- `slack.posts.login_approvals: true` と `slack.channels.login_approvals` の両方が要ります。`true` にしてチャンネルがなければ、設定の確認で断ります。
- チャンネルは承認用(`channels.approvals`)と同じでもかまいません。
- 管理画面の「Slack settings」の「Post login approvals」と「Login approvals channel ID」でも変えられます。

### 投稿する内容

- ユーザー名、プロトコル、ターゲット(あれば)、接続元のアドレス、セキュリティキー、依頼の時刻(UTC)
- 「承認」「拒否」のボタンと、「ユーザーから伝えられたキーと同じときだけ承認する」旨の短い注意
- 名前とアドレスは、ほかの投稿と同じく伏せ字の規則を通し、`plain_text` の欄にだけ入れます。通知の代替テキストには決まった文言だけを入れます。
- パスワードなどの認証情報は載せません。セキュリティキーは照合のための値で、秘密ではありません。

### いつ投稿するか

- ログインに残っているのがブラウザー承認だけになったとき(パスワードや公開鍵など、ユーザーの認証ポリシーが求めるほかの要素がそろったとき)だけ投稿します。ほかの要素がまだなら投稿しません。
- エージェントのログインは投稿しません。
- 1 つの承認依頼につき 1 回だけ投稿します。再起動しても、複数ノードでも重複しません。
- オンにした時点でまだ待っている依頼も投稿します(まだ決められるため)。始まってから 10 分(ログインの承認を待つ上限)を過ぎた依頼は投稿しません。

### 誰が押せるか

押された時点で、次の **すべて** を満たす場合だけ決定します。

1. 上の「ボタンの押下を受け付ける条件」の 1〜4 と同じ確認(アプリ ID、ワークスペース、チャンネルは `channels.login_approvals`、Warpgate が投稿したそのメッセージ)
2. ログインの承認がオンで、依頼がまだ決まっておらず、残っているのがブラウザー承認だけで、エージェントのログインではない
3. 押した人の Slack アカウントを管理者が Warpgate のユーザーに紐づけていて(無効にされたアカウントは紐づけがないものとして扱う)、そのユーザーが管理ロールの「Sessions」の「Approve」(セッションの承認)の権限を持っている

自分のログインかどうかは問いません。この判定は I/O のない関数 `warpgate_common::chat_approval_policy::check_login_decision` にまとめてあり、Kani がすべての入力について性質を確認しています(`security/kani/chat_login_approval.rs`)。

### 決定

- 承認は、その 1 回の接続だけを通します(ブラウザーの「今回だけ」と同じ)。覚えさせる承認は Slack からはできません。
- 決定は、ブラウザーでの決定と同じ関数で記録します。まだ決まっていない依頼だけを更新するので、2 人が同時に押しても 1 回しか効きません。決定した人は依頼の行と監査ログに残ります。
- 決まると(Slack でもブラウザーでも)、メッセージを書き換えて結果と決定した人を載せ、ボタンを外します。取り消しや期限切れのときは「決定なし」と書き換えます。
- 断った押下は、押した人にだけ見えるメッセージで理由を返します。

### 運用

1. ユーザーがログインすると、端末にセキュリティキーが表示されます。
2. ユーザーは、そのキーを管理者に伝えます(Slack 以外の手段でもかまいません)。
3. 管理者は、投稿のキーと伝えられたキーが同じことを確かめてから「承認」を押します。違えば「拒否」を押します。

### 監査ログ

- `SessionApprovalResolved1`: ブラウザーでの決定と同じ、承認・拒否の記録(決定した Warpgate ユーザーを含む)
- `SlackLoginDecision1`: 決めたログインのセッション、ログインしたユーザー、承認か拒否か、押した Slack のワークスペース ID とユーザー ID、対応する Warpgate ユーザー
- `SlackLoginDecisionRefused1`: 断った押下と理由(`wrong_app`、`wrong_workspace`、`wrong_channel`、`wrong_message`、`no_such_login`、`disabled`、`not_pending`、`not_ready`、`agent`、`unlinked`、`no_permission` など)

## 承認の取り消し

ロールの申請やログインが承認されると(Slack のボタンでも、管理画面やブラウザーでも)、Slack に投稿してあったものに限り、その投稿のスレッドに返信を 1 つ付け、「承認を取り消す」ボタンを置きます。Slack に投稿していない申請やログインには付けません。押すと、Slack の確認ダイアログが出ます。[^confirm]

### 誰が押せるか

承認のボタンと同じです。上の「ボタンの押下を受け付ける条件」の 1〜5 と同じ確認(ただしメッセージは、Warpgate がその承認のために付けた返信そのもの)をし、さらに紐づけ先のユーザーが次の権限を持っていることを求めます。

- ロールの申請: 申請を決定する権限(「Ticket requests manage」)
- ログイン: セッションの承認の権限(「Sessions」の「Approve」)

この判定は I/O のない関数 `check_chat_cancel` と `check_login_cancel`(`warpgate_common::chat_approval_policy`)にまとめてあり、Kani がすべての入力について性質を確認しています(`security/kani/chat_cancel.rs`)。

管理画面の「Requests」でも、まだ効いている承認の一覧から同じ取り消しができます(同じ権限が要ります。確認は 1 回です)。

### 何が起きるか

- ロールの申請: その承認で付与した分だけを取り消します。管理者が申請とは別に付けていた分や、ほかの承認済みの申請でまだ続いている分は、終わる時刻も含めてそのまま残ります(返信と管理画面に「別の付与で引き続き有効」と出ます)。残らなければ、ロールはすぐに終わります。そのロールがなくなって行き先に届かなくなったセッションは、すぐに閉じます。ほかのロール、認証情報、アカウントには触れません。
- ログイン: その 1 つの接続がまだ開いていれば閉じます。ほかの接続には触れません。「Web approval cache period」でターゲット単位や全ターゲットの承認を使い回せる場合は、その使い回しも止めます。
- 取り消しは 1 回の書き込みトランザクションで行い、承認済みのものだけを変えます。2 人が同時に押しても 1 回しか効きません。

取り消すと、返信を「<取り消した人> が <時刻> に取り消しました」に書き換えてボタンを外し、元の投稿も取り消したと分かる表示にします。管理画面の申請履歴では、状態が「取り消し済み」(`cancelled`)になります。

取り消すものがもうないとき(付与した期間が終わった、接続が終わって使い回しもない)は、ボタンを外して「終了しました」と書き換えます。それでも押下が届いたら「すでに終了しています」と返し、何も変えません。

この機能より前に承認されたロールの申請は、付与の記録がないため取り消せません(ボタンも付きません)。

### 監査ログ

- `TicketApprovalCancelled1`: 取り消した人、申請、ロール、場所(`via` は `slack`、`discord` または `admin`)、ロールが終わったか(`role_ended`)、残った場合はいつまでか(`kept_until`)
- `LoginApprovalCancelled1`: 取り消した人、ログインのセッションとユーザー、ターゲット、場所、接続を閉じたか(`connection_closed`)、使い回しを止めたか(`reuse_ended`)
- `SlackApprovalCancel1`: 押した Slack のワークスペース ID とユーザー ID、対応する Warpgate ユーザー
- `SlackApprovalCancelRefused1`: 断った押下と理由(`wrong_app`、`wrong_workspace`、`wrong_channel`、`wrong_message`、`disabled`、`already_cancelled`、`ended`、`unlinked`、`no_permission` など)

## 1. Slack アプリを作る

1. <https://api.slack.com/apps> で「Create New App」を押し、名前と、使うワークスペースを選んで作成します。[^app-settings]
2. 「OAuth & Permissions」の「Bot Token Scopes」に **`chat:write` だけ** を追加します。[^app-settings][^chat-write] メッセージを読むスコープ(`channels:history` など)や `chat:write.public` は付けません。
3. 「Socket Mode」を開き、「Enable Socket Mode」をオンにします。オンにすると、イベントとボタンの押下は WebSocket だけで届き、Request URL は不要になります(入力もできません)。[^socket-mode]
4. 途中で App-Level Token の作成を求められます(「Basic Information」の「App-Level Tokens」からも作れます)。スコープは **`connections:write`** だけを付けます。`xapp-` で始まるトークンが発行されます。[^socket-mode][^connections-write][^tokens]
5. 「Interactivity & Shortcuts」をオンにします。Socket Mode を使う場合、Request URL は要りません。(Slack の文書は、Socket Mode のときにこの切り替えが必要かどうかを明記していません。オンにしておいてください。)
6. 「OAuth & Permissions」の「Install to Workspace」でワークスペースにインストールします。同じ画面に `xoxb-` で始まる bot のトークンが表示されます。[^app-settings][^tokens] スコープを変えたら、インストールし直します。

## 2. チャンネルを用意する

1. 承認用のチャンネルを 1 つ作ります。決定してよい人だけが入れる非公開チャンネルにするのが安全です。警報や報告も投稿するなら、種類ごとにチャンネルを作ります(承認用とは分けます)。
2. 各チャンネルで `/invite @<アプリ名>` を実行し、アプリを招待します。`chat:write` だけのアプリは、招待されたチャンネルにしか投稿できません。[^app-settings][^post-message]
3. ID を控えます。
   - チャンネル ID(`C…` または `G…`)と ワークスペース ID(`T…`): ブラウザで Slack を開いたときの URL `https://app.slack.com/client/<ワークスペース ID>/<チャンネル ID>` に出ます。[^formatting]
   - 人のユーザー ID(`U…`): プロフィールの「…」メニューから「メンバー ID をコピー」で取れます。[^formatting]

## 3. トークンを置く

トークンは設定ファイルにもリポジトリにも書きません。次のどちらかで渡します。

- **環境変数**
  - `WARPGATE_SLACK_BOT_TOKEN`: bot のトークン(`xoxb-…`)
  - `WARPGATE_SLACK_APP_TOKEN`: App-Level Token(`xapp-…`)
  - systemd なら、権限 `0600` の `EnvironmentFile` に書くか、`LoadCredential` を使います。
- **秘密値のバックエンド**(Vault / OpenBao)
  - `slack.bot_token` / `slack.app_token` に `secret://<backend>/<mount>/<path>#<field>` 形式の参照を書きます。
  - 参照以外(トークンそのもの)を書くと、連携は起動しません。
- **管理画面**(下の「管理画面で設定する」)

トークンはログにも、Slack に送る本文にも、管理 API の応答にも出しません。Web API には `Authorization` ヘッダーでだけ送ります。

## 4. 設定する

```yaml
external_host: gateway.example.net   # リンクの基点(または slack.admin_url)
slack:
  enabled: true
  # bot_token: "secret://vault/kv/warpgate/slack#bot"   # 環境変数を使うなら書かない
  # app_token: "secret://vault/kv/warpgate/slack#app"
  team_id: T0123ABCD                 # ワークスペース ID
  channels:
    approvals: C0123ABCD             # 承認用チャンネルの ID(1 つだけ。有効な間は必須)
    # alerts: C0123ALRT              # 警報
    # periodic_checks: C0123PCHK     # 定期チェックの報告
    # vulnerabilities: C0123VULN     # 脆弱性の報告
    # work_logs: C0123WLOG           # 作業ログの報告
    # login_approvals: C0123LOGN     # ログインの承認(posts.login_approvals: true も要る)
  # posts:                           # 書かなければ、チャンネルを設定した種類がオン
  #   work_logs: false               # チャンネルはそのままで止める
  # alert_events: [SshChannelDenied1, AgentRequestRefused1, ...]   # 既定の一覧を変える場合
  # proxy: http://127.0.0.1:3128     # 下の「プロキシ経由で動かす」を参照
  language: ja                       # アプリが表示する言語。en(既定)か ja
```

- `slack.admin_url` を書かなければ、`https://<external_host>/@warpgate/admin` をリンクの基点に使います。
- `slack:` の変更は、Warpgate が設定ファイルを読み直した時点から、再起動なしで効きます。ボタンの判定は押された時点の設定で行います。
- トークンか `proxy` が変わると、Slack に接続し直します。環境変数は起動時の値です。
- 管理画面の「暗号」(cryptography)の「耐量子暗号の強制」で「Slack」をオンにすると、Slack への接続(Web API と Socket Mode の WebSocket。プロキシ経由も含む)は、耐量子の鍵交換ができなければ断ります。既定はオフで、そのときは相手が対応していれば耐量子、しなければ従来の方式でつなぎます。切り替えると、Slack に接続し直します。
- `slack.language` は、アプリが Slack に表示する文の言語です。`en`(英語、既定)と `ja`(日本語)があります。
  - 対象は、メッセージの本文と見出し、通知に出る代替テキスト、ボタンの文字、管理画面へのリンクの文字、ボタンを押した人への返答(断った理由を含む)です。
  - 英語のままのもの:監査ログのイベント名と項目、Warpgate のログ、ボタンの action_id と value、記録として残る値(Slack から却下した申請の理由 `Denied from Slack` など)、ターゲット名・ユーザー名・ID などの名前。
  - 読み直しの後は、次に投稿・更新するメッセージから新しい言語になります。投稿済みのメッセージも、決定が出て更新されるときにその時点の言語で書き直されます。
- 以前の `slack.chat_approval`(`targets` と `max_duration`)は使われなくなりました。書いてあっても読み込みはできますが、判定には使いません。どの申請を誰に許すかは、ロールの申請の設定([短時間の SSH アクセス](ssh-short-lived-access.md#role-requests))で決まります。
- 同じ設定は管理画面でも変えられます(次の節)。

## 管理画面で設定する

「Manage」→「Slack settings」で、この連携の設定とトークンを変えられます。サーバーにログインする必要はありません。

- **どの値が効くか**(設定ごとに決まります)
  - 管理画面で保存した値があれば、それが効きます。
  - 保存していない設定は、設定ファイルの値(ファイルに書いていなければ既定値)が効きます。
  - 画面には、設定ごとに値の出どころ(「保存済み」か「設定ファイル」)を表示します。「設定ファイルに戻す」で保存した値を消すと、ファイルの値に戻ります。
  - 管理画面で変えられる設定:`enabled`、`language`、`team_id`、`channels.*`、`posts.*`、`alert_events`、`proxy`、`admin_url`。以前保存した `chat_approval.*` の値は無視します。
  - 種類のスイッチ(「アラートを投稿」など)は、効いている状態(オンかオフか)を表示します。スイッチを保存していなければ、チャンネルの有無で決まる状態を表示します。
- **トークン**(bot トークンと App-Level Token)
  - 効くのは、管理画面で保存したもの、なければ設定ファイルの `secret://` 参照、なければ環境変数の順です。
  - 保存したトークンは、他の資格情報と同じく、`WARPGATE_ENCRYPTION_KEY` が設定されていればデータベースの中で暗号化します。鍵の入れ替えのときも他の資格情報と一緒に暗号化し直します。
  - `WARPGATE_ENCRYPTION_KEY` を設定していなければ、管理画面で保存したトークンは、他の資格情報と同じく暗号化せずにデータベースに保存されます。
  - 書き込み専用です。管理 API も画面も、トークンを返しません。返すのは「設定されているか」と「出どころ」(保存済み・設定ファイル・環境変数・未設定)だけです。ログにも監査ログにも出しません。
- **反映**
  - 保存すると、再起動なしで効きます。トークンや接続のしかたに関わる設定(`proxy`)が変わると、接続し直します。
  - 接続し直したときや止めたときは、前の接続が処理中のボタンでは何も決定しません(申請は保留のままです)。
  - 他のノードは、数秒以内に新しい値に切り替わります。
  - 効いている設定が使えないとき(形式の誤り、トークンがないなど)は、連携を止め、理由を画面に表示します。弱い確認に切り替えて動き続けることはしません。
  - 設定ファイルの `secret://` 参照から読んだトークンは、保存の直後と 1 分ごとに読み直します。接続中に読み直せなくなったときは、前に読んだトークンで接続を続け、問題を画面に表示します。その間、新しい接続は作りません。
  - 画面の状態表示は、応答したノードのものです。
- **確認**
  - 保存の前に、設定ファイルと同じ確認(ID の形式、URL の形式など)をします。通らない値は保存しません。
  - オフにする保存は、設定ファイルにだけある問題では断りません(オフにはいつでもできます)。管理画面で保存する値は、オフのときも確認します。
- **権限**
  - 画面の表示と変更には「Edit configuration」(設定の編集。インスタンス全体の設定の権限)が要ります。
  - 変更は、監査ログに `ChatSettingsChanged1` として、変更した人と、保存した設定・戻した設定の名前(値は含めません)が残ります。

## 予期しないエラーで止まったとき

連携の中のループがパニックで止まると、監査ログに `BackgroundTaskStopped1`(何が起きたか、ソースの場所、呼び出しの経路)を書き、画面の状態を「停止」にして、時刻・場所・メッセージの先頭を表示します。連携の残りのループも止めます。自動では動かし直しません。原因を確かめてから、画面の「Start again」(再開)で動かし直します。詳しくは [background-tasks.md](background-tasks.md) を見てください。

## 5. Slack アカウントを紐づける

管理画面の「Manage」→「Slack」で、ワークスペース ID、Slack のユーザー ID、Warpgate のユーザーを紐づけます。

- 操作には「Admin roles manage」の権限が要ります。紐づけは、その人に Warpgate の権限で決定させることと同じ意味を持つためです。
- 同じユーザー ID でも、ワークスペースが違えば別のアカウントとして扱います。
- エージェントは紐づけられません。
- 解除(「Unlink」)は、確認してから行います。
- 紐づけと解除は、監査ログに `SlackUserLinked1` / `SlackUserUnlinked1` として残ります。

## 6. プロキシ経由で動かす

Warpgate を動かすマシンから直接インターネットに出られないようにし、通信先を絞った HTTP プロキシだけを通す構成にできます。

```yaml
slack:
  proxy: http://127.0.0.1:3128
```

- `proxy` を書くと、Web API も WebSocket も、**すべて** このプロキシに `CONNECT` で接続を頼みます。プロキシが断ったり止まっていたりしても、直接の接続には切り替えません(失敗としてログに出し、間を空けて再試行します)。
- 書かなければ直接接続します。`HTTPS_PROXY` などの環境変数は、どちらの場合も使いません。
- 書けるのは `http://ホスト:ポート` だけです(認証情報、パス、`https://`、`socks5://` は不可)。

プロキシで許可する必要がある接続先は次のとおりです。すべてポート 443 です。

| 接続先 | 用途 |
| --- | --- |
| `slack.com` | Web API(`apps.connections.open`、`chat.postMessage`、`chat.update`、`chat.postEphemeral`) |
| `wss.slack.com` と `wss-*.slack.com`(例: `wss-primary.slack.com`) | Socket Mode の WebSocket |

正規表現で書くなら、許可するホスト名は次の 2 つです。

```text
^slack\.com$
^wss(-[a-z0-9-]+)?\.slack\.com$
```

WebSocket の URL は固定ではなく、接続のたびに `apps.connections.open` で受け取ります。[^socket-mode][^connections-open] 文書の例には `wss.slack.com`、`wss-primary.slack.com`、`wss-111.slack.com` などがありますが、Slack はホスト名の決まった形を約束していません。プロキシのログに拒否されたホスト名が出たら、それが一覧を広げる合図です(Warpgate 側は `.slack.com` 配下以外には繋ぎません)。

## 動作の詳細

- **接続**
  - `apps.connections.open` に App-Level Token を `Authorization` ヘッダーで送り、WebSocket の URL を受け取ります。トークンを POST の本文に入れると Slack はエラーを返します。[^connections-open]
  - 受け取った URL を確かめ(`wss://`、ポート 443、`.slack.com` 配下)、接続します。URL には一時的なチケットが含まれるため、ログには出しません。
  - 接続直後に Slack が送る `hello` から、このアプリの ID を受け取ります。[^socket-mode]
  - Slack からの各メッセージ(envelope)には、処理より先に `envelope_id` だけを返して受領を伝えます。[^socket-mode] Slack の文書は、ボタンの押下などへの応答を 3 秒以内に求めています。[^ack]
  - Slack は数時間ごとに接続を更新し、その前に `disconnect` を送ります。受け取ったらすぐ新しい URL を取り直して接続します。`link_disabled`(Socket Mode がオフにされた)のときは、5 分おきに試します。[^socket-mode]
  - 30 秒ごとに WebSocket の ping を送り、2 分間なにも届かなければ接続を捨てて繋ぎ直します。失敗が続くときは、最大 60 秒まで間隔を広げます。
  - 接続が切れている間に押されたボタンは届かないことがあります。[^socket-mode] 押した人には Slack 側でエラーが出るので、押し直してもらいます。管理画面での決定はいつでもできます。
- **投稿**
  - Warpgate の表(申請、監査ログ、報告)を数秒ごとに走査し、新しい出来事を投稿します。Slack で決定されたときは、すぐにメッセージを更新します。
  - 投稿に失敗したら間隔を空けて再試行し、20 回で諦めます。Slack の速度制限(HTTP 429)には、`Retry-After` の秒数だけ待って従います。[^rate-limits]
    - 諦めた投稿は、送れた投稿とは別に記録し、ログにエラーとして残します。再試行はしません。直近 7 日間に諦めた件数が 1 件以上あれば、設定画面に「Posts given up (last 7 days): <件数>」(日本語表示では「送信を打ち切った投稿（直近 7 日間）：<件数> 件」)と表示します(全ノードの合計)。
- **オンにしたとき過去を流さない仕組み**
  - 走査する表ごと(申請、監査ログ、報告)に「どこまで読んだか」の位置をデータベースに保存しています。種類ごとに、最後にオフだった時刻(下限)も保存しています。
  - 種類がオフの間は、走査のたびにその位置と下限を現在の時刻へ進めます。連携全体が無効の間も、数秒ごとにすべての位置と下限を進めます。
  - オンになった後の走査は、位置から少し(60 秒)さかのぼって読みますが、下限より前には戻りません。したがって、オフの間の出来事は送信待ちの列に入りません。
  - 判定は数秒ごとの走査の時点で行うため、切り替えの直前・直後の数秒の出来事は、どちらに入ることもあります。
  - オフにした後も送信待ちの列に残っていた投稿は、送る時点の設定で確かめ、オフなら送りません。
  - 設定が確認を通らずに止まっている間は、位置を進めません。直した後、止まっていた間の出来事を投稿します。
  - 複数ノードで、ノードごとの設定ファイルが食い違う(あるノードでは無効、別のノードでは有効)と、無効のノードが位置を進めるため、有効なノードの投稿が抜けることがあります。設定はノード間でそろえてください。
- **複数ノード**
  - 投稿は取り合いになっても 1 回だけです。
  - Socket Mode の接続はノードごとに張られ、Slack はどの接続に届けるかを決めません。[^socket-mode] どのノードで受けても同じ判定をしますが、`slack.enabled` は 1 ノードだけで有効にするのが分かりやすいです。

## 限界

- **通信先を Slack に絞っても、1 つのワークスペースに絞ったことにはなりません。** プロキシの許可は `slack.com` 単位なので、同じ通信路で別のワークスペースのトークンも使えます。ワークスペースの限定は、Warpgate の判定(`team_id`)と、トークンの管理で行います。
- **Slack 側のアカウント管理には依存します。** 紐づけた Slack アカウントが乗っ取られれば、その人の権限で(上の条件の範囲内で)決定されます。Slack のワークスペースで 2 要素認証を必須にし、承認チャンネルの参加者を絞ってください。Slack で決定できる範囲は管理画面と同じなので、申請できるロールとその最大期間を狭く保ち、「Ticket requests manage」を持つ人を絞るのが基本の防御です。
- Slack の文書は、Socket Mode の受領期限や ping/pong の扱いを明記していません。上の動作は、文書と Slack 公式 SDK の記述から決めたものです。
- 本物の Slack に対する動作は、自動テストでは確かめていません。テストは Slack を模したサーバー(Web API、Socket Mode、CONNECT プロキシ)で行っています。

## 出典(Slack 公式文書、2026-12-05 に確認)

[^socket-mode]: Socket Mode の有効化、App-Level Token、`apps.connections.open`、URL が固定でないこと、`hello`、envelope と `envelope_id` での受領、`disconnect`(`warning` / `refresh_requested` / `link_disabled`)、数時間ごとの更新、最大 10 接続とどの接続に届くかが決まらないこと、Socket Mode をオンにするまでイベントを失いうること、Request URL が不要になること。<https://docs.slack.dev/apis/events-api/using-socket-mode>
[^connections-open]: `apps.connections.open`: App-Level Token を `Authorization` ヘッダーで送る(POST の引数にするとエラー)、応答の `url`。<https://docs.slack.dev/reference/methods/apps.connections.open>
[^connections-write]: `connections:write`: App-Level Token 用で、`apps.connections.open` を呼べるようにするスコープ。<https://docs.slack.dev/reference/scopes/connections.write>
[^tokens]: bot のトークンは `xoxb-`、App-Level Token は `xapp-` で始まる。<https://docs.slack.dev/authentication/tokens>
[^chat-write]: `chat:write` で `chat.postMessage`、`chat.update`、`chat.postEphemeral`、`chat.delete`(アプリ自身のメッセージ)を使える。<https://docs.slack.dev/reference/scopes/chat.write>
[^post-message]: `chat.postMessage`: 新しいアプリは最初からすべての公開チャンネルに投稿できるわけではない(`chat:write.public` が要る)、`unfurl_links` / `unfurl_media`、応答の `ts`、スレッドへの返信の `thread_ts`。<https://docs.slack.dev/reference/methods/chat.postMessage>
[^section]: section ブロックの `text` は 3000 文字まで。<https://docs.slack.dev/reference/block-kit/blocks/section-block>
[^chat-update]: `chat.update`: `channel` と `ts` でアプリ自身のメッセージを更新する。`blocks` を渡すと置き換わる。<https://docs.slack.dev/reference/methods/chat.update>
[^ephemeral]: `chat.postEphemeral`: 指定した人にだけ見えるメッセージ。その人がチャンネルにいる必要がある。<https://docs.slack.dev/reference/methods/chat.postEphemeral>
[^block-actions]: `block_actions` の内容(`team.id`、`user.id`、`api_app_id`、`container.channel_id`、`container.message_ts`、`actions[]`)。<https://docs.slack.dev/reference/interaction-payloads/block_actions-payload>
[^ack]: 押下などを受け取ったら 3 秒以内に受領を返す(HTTP の場合の記述)。<https://docs.slack.dev/interactivity/handling-user-interaction>
[^formatting]: `&` `<` `>` のエスケープ、メンションの書き方、メンバー ID のコピー、チャンネル URL の形。<https://docs.slack.dev/messaging/formatting-message-text>
[^app-settings]: アプリの作成、Bot Token Scopes への追加、Install to Workspace、トークンの表示場所、`/invite` でアプリをチャンネルに招待する、アプリは既定では公開チャンネルに投稿できない。<https://docs.slack.dev/app-management/quickstart-app-settings>
[^rate-limits]: 速度制限、HTTP 429 と `Retry-After`、`chat.postMessage` はおおむねチャンネルごとに毎秒 1 件。<https://docs.slack.dev/apis/web-api/rate-limits>
[^confirm]: 確認ダイアログ(`confirm`): ボタンなどに付けて押す前に確認する。`title` は 100 文字、`text` は 300 文字、`confirm` と `deny` は 30 文字まで、`style` は `danger` か `primary`。2026-12-09 に確認。<https://docs.slack.dev/reference/block-kit/composition-objects/confirmation-dialog-object>
