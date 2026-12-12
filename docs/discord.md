# Discord 連携

Warpgate の中で動く bot が Discord に通知を投稿し、保留中の期間付きのロールの申請は Discord のボタンで承認・却下できます。ブラウザー承認を待つログインも、オンにすれば Discord のボタンで承認・拒否できます(下の「ログインの承認」)。承認した後は、Discord から承認を取り消せます(下の「承認の取り消し」)。

- **Discord は「見る場所・話す場所」です。** 記録の正本は Warpgate にあり、Discord が消えても申請・判断・報告・スレッドでの発言の記録は Warpgate に残ります。
- **Warpgate を外部に公開しません。** bot が Discord の Gateway(WebSocket)へ外向きに接続するだけで、Discord から Warpgate への受信用 URL(Interactions Endpoint URL など)は作りません。ボタンの押下も、この外向きの接続で受け取ります。[^interactions-gateway]
- **既定では無効です。** 設定ファイルで `discord.enabled: true` にしたときだけ動きます。Discord が落ちていても、トークンが無くても、Warpgate 本体と管理画面での承認には影響しません(問題はログに出て、連携だけが止まります)。

## 何が投稿されるか

| 種類 | 投稿先(`discord.channels.*`) | 内容 |
| --- | --- | --- |
| 申請 | `approvals` | 重い申請の印(下記)、申請者(エージェントには「(agent)」、`ja` では「（エージェント）」と表示)、ロール(ロールの申請になる前の申請ではターゲット)、時間(長さだけ。終わる時刻は出さない)、理由、ロールの中身(下記)、申請 ID、管理画面へのリンク。Discord で決定できる申請にだけ「Approve」「Deny」(`ja` では「承認」「却下」)ボタンが付く。続けて、コマンドの一覧を返信で送る(下記) |
| 承認・却下 | `approvals` | 結果、決定した人、却下理由、ロールの中身。元の申請メッセージのボタンは外れる。承認なら、この投稿への返信に「承認を取り消す」ボタンが付く(下の「承認の取り消し」)。取り消されると「取り消し」と、取り消した人と時刻に書き換わる |
| 失効 | `approvals` | ロールの申請になる前の申請から発行されたチケットが有効期限を迎えたこと(承認で付与したロールの終わりは投稿しない) |
| 警報 | `alerts` | `alert_events` に挙げた監査イベント(既定では、チャネルポリシーによる拒否 `SshChannelDenied1`、エージェントの許可外アクセスの拒否、許可外の場所からの認証情報の使用の拒否、期限切れの認証情報の拒否)。断ったボタンの押下(`ChatTicketDecisionRefused1`、`ChatLoginDecisionRefused1`、`ChatApprovalCancelRefused1`)は既定に入っていません。警報にしたいときは、「Alert events」に書き足します |
| ログインの承認 | `login_approvals` | ブラウザー承認を待つログイン。承認・拒否のボタン付き(下の「ログインの承認」。既定はオフ) |
| エージェントの報告 | `periodic_checks` / `vulnerabilities` / `work_logs` | 題名、重要度、エージェント、ターゲット、Warpgate 内のリンクだけ。**本文は載せない**(秘密情報が含まれていても Warpgate の外へ出ない) |

**警報は、Warpgate が拒否した(ブロックした)試みの知らせです。許可されたアクセスの知らせではありません。** 警報が届いたとき、その操作は通っていません。(`alert_events` を既定から変えて、拒否以外のイベントを加えた場合は別です。)

### 種類ごとのオン・オフ

- **承認(申請・決定・失効)は、連携が有効な間は常にオンです。** 切ることはできません。そのため、有効にするには `discord.channels.approvals` が必須です。
  - 以前の版では、`channels.approvals` なしで有効にすると、承認以外(警報や報告)だけを投稿していました。この版では、そうした設定では連携が止まり、理由をログと管理画面に表示します(何も投稿しません)。動かし続けるには、承認用チャンネルを設定してください。
- **連携を無効にすると、すべての種類が止まります。**
- 承認以外の種類は、`discord.posts` の次のスイッチで 1 つずつ切り替えます。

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

ロールの申請の投稿には、承認すると何ができるようになるかを載せます。

- **ターゲット**: 申請者にとって新しいターゲットと、ほかのロールですでに使えるターゲットに分けて、名前を最初の 5 件まで載せます。残りは「ほか n 件」とし、全部は返信に載せます。
- **実行できるもの**: 「任意のコマンド」か「登録コマンド n 件」の 1 行と、シークレットのマスクの有無。
- **ロールの説明**: 説明があれば載せます。

### コマンドの一覧の返信

申請の投稿の後に、その投稿への返信([`message_reference`](https://docs.discord.com/developers/resources/message#create-message))として、ロールのターゲットの全部と、登録コマンドが実行するコマンド行を送ります。[^reply]

- コマンド行は、プログラムと引数をそのまま並べ、パラメーターは `{名前}` の形で示します。続く行に、各パラメーターが取れる値(型)を書きます。
- ロールが任意のコマンドを許す場合は、制限がないことを書きます。
- `record_thread_comments` でスレッドを作る場合も、返信はスレッドではなくチャンネルに送ります。
- 1 通は Discord の上限の 2000 文字に収め、収まらなければ複数の返信に分けます(各返信に「(1/2)」のような番号を付けます)。[^message-limit]
- 返信は投稿とは別に送信待ちの列に入れます。返信の失敗はログに残して投稿と同じく再試行し、投稿やボタンを妨げません。

### 重い申請の印

申請したロールが重いロールの場合、申請の投稿の 1 行目に、次の決まった文を太字で出します。詳細を開かなくても分かるようにするためです。

| `en` | `ja` |
| --- | --- |
| ⚠️ Heavy request | ⚠️ 重い申請 |

印を決めるのはロールが重いかどうかだけで、理由は並べません。「任意のコマンド」か「シークレットのマスクなし」のロールは、自動で重いロールになります。どちらでもないロールは、管理者が手で付けた指定(既定はオフ)で決まります。2 つの設定は、ロールの中身の「Runs:」の行(`ja` では「実行できるもの」)で事実として見せます。以前は印に理由(重いロールに指定・任意のコマンド・シークレットのマスクなし)を並べていました。

「重いロール」の指定は、管理画面のロールのページ(「Heavy role」のスイッチ)か管理 API(`PUT /role/{id}/heavy`)で変えます。変更は監査ログ(`RoleHeavyChanged1`)に残ります。指定は印を出すだけで、何も許可しません。任意のコマンドかマスクなしの間はオフにできず(API は 409 を返します)、スイッチはオンのまま操作できません。2 つとも外すと、手で付けた指定に戻ります。

印は投稿の時点のロールの設定から作ります。管理画面の申請一覧の行にも同じ印を出し、任意のコマンドとシークレットのマスクなしは印とは別に普通の文でも見せます。

### 古いボタンでは承認しない

承認ボタンの `custom_id` には、投稿の時点で見せたロールの中身の要約(ダイジェスト)を入れてあります。ダイジェストは、ロールの名前と説明、ターゲットの名前とそのうち申請者がすでに使えるもの、コマンドとそのコマンド行、任意のコマンド、シークレットのマスク、重いロールかどうかから作ります(SHA-256 の先頭 128 ビット)。

押された時点のロールがボタンのダイジェストと違えば、承認しません。押した人に「申請の内容が変わりました…」と答え、投稿と返信を今のロールの中身に書き換えます。書き換えた投稿のボタンを押すと決定します。この変更の前に投稿したボタン(ダイジェストのないもの)も、同じく承認せずに書き換えます。却下のボタンは、ロールが変わっても使えます。

申請者がすでに使えるターゲットも見せた内容のうちです。たとえば、申請者が別の期間付きのロールで使えていたターゲットは「すでに使える」と表示されます。投稿の後にそのロールの期限が来ると、そのターゲットは新しく使えるようになるものに変わるため、古いボタンは 1 回断られ、投稿が書き換わります。

承認の監査ログ(`TicketApprovalDecided1`)には、投稿で見せたターゲットの名前とダイジェストを残します。

エージェントや利用者や管理者が書いた文字列(理由、題名、ユーザー名、ロール名と説明、ターゲット名、コマンド行など)は、次のように加工してから載せます。

- 申請の投稿と返信では、秘密に見える部分を、セッションの出力と同じ規則で伏せる([シークレットのマスク](secret-masking.md))
- メンションにならない: `@everyone` などは無効化し、さらに `allowed_mentions` を空にして送る
- 書式やリンクとして解釈されない: Markdown の記号はエスケープし、`://` も分断する
- 改行や見えない制御文字は取り除く
- 長さの上限で切る

リンクのプレビューも出しません。

## Discord で承認・却下できる申請

Discord のボタンで決定できるのは、次の **すべて** を満たす場合だけです。

1. 連携が有効で、承認用チャンネルが設定されている
2. その時点の承認用チャンネル(`channels.approvals`)で押された
3. Warpgate がその申請のために投稿したメッセージそのもので押された(投稿したチャンネルも一致する)
4. 期間付きの申請である(ロールの申請になる前の恒久アクセスの申請は不可)
5. 申請がまだ決定されていない
6. ボタンを押した人の Discord アカウントを、管理者が Warpgate 側で Warpgate のユーザーに紐づけている(本人の自己申告では紐づけられない)。紐づけ先のアカウントが無効にされていれば、紐づけがないものとして断る
7. そのユーザーが申請を決定する権限(管理ロールの「Ticket requests manage」)を持っている

申請者本人かどうかは問いません。権限を持つ人は、自分の申請も決定できます(管理画面と同じです)。

以前の `discord.chat_approval`(`targets` と `max_duration`)は使われなくなりました。書いてあっても読み込みはできますが、判定には使いません。どの申請を誰に許すかは、ロールの申請の設定([短時間の SSH アクセス](ssh-short-lived-access.md#role-requests))で決まり、管理画面と Discord で同じです。

それ以外はボタンを出さず、「管理画面で決定してください」と理由を添えて投稿します。押された時点でも、上の条件を改めてすべて確認します。その間に設定や権限が変わっていれば、そこで止めます。承認用チャンネルを変えると、前のチャンネルに残る投稿のボタンでは決定できません(管理画面で決定してください)。

1 と、4 から 7 の判定は I/O のない関数 `warpgate_common::chat_approval_policy::check_chat_decision` にまとめてあります。Kani がすべての入力について性質を確認し、変異テストで証明が空振りしていないことも確かめています(`security/kani/chat_approval.rs`、`security/kani/mutations.tsv`)。

決定そのものは、管理画面と同じ関数で行います。まだ決まっていない申請だけを更新するので、2 人が同時に押しても 1 回しか効きません。承認では、管理画面と同じく設定を読み直します(ロールがまだ申請できるか、申請者が条件を満たすか、期間を最大期間で切り詰める)。通らなければ承認せず、押した人に「この申請はもう承認できません」と返します(監査ログの理由は `cannot_approve`)。保留中の申請の有効期限(「Pending requests expire after」)を過ぎた申請も承認せず、「この申請は期限切れです」と返します(理由は `expired`)。期限内に判断されず自動で却下された申請では、決定した人の欄が「automatic expiry (not decided in time)」(`ja` では「期限切れによる自動却下（期限内に判断されませんでした）」)になります。記録された英語の却下理由(`Expired: not decided in time`)の行は出しません。ロールの申請になる前のターゲットへの申請も、無効にされたアカウントの申請も、同じく承認できません(却下はできます)。

監査ログには次の 2 つが残ります。

- `TicketApprovalDecided1`: 決定した Warpgate ユーザー、決定した場所(`via` は `discord`)、承認では表示されていた重さ
- `ChatTicketDecision1`: 押した Discord ユーザー ID と、対応する Warpgate ユーザー

断った押下は、押した人にだけ見えるメッセージで理由を返し、すべて理由付きで `ChatTicketDecisionRefused1` として残ります(`unknown_presser`、`wrong_channel`、`wrong_message`、`no_such_request`、`disabled`、`permanent`、`no_duration`、`not_pending`、`unlinked`、`no_permission`、`cannot_approve`、`expired`、`heavier_than_shown`、`changed_since_shown`)。`unknown_presser` は押した人の Discord ユーザー ID を読み取れなかった押下で、その記録には Discord ユーザー ID(`discord_user_id`)が入りません。`no_such_request` は申請がもうない押下です。

## ログインの承認

SSH などのログインでブラウザー承認(端末に表示されるセキュリティキーを確かめて承認する方式)を求められたとき、その承認を Discord のボタンでもできるようにします。Slack 連携の「ログインの承認」と同じ働きです。既定はオフです。

### 設定

- `discord.posts.login_approvals: true` と `discord.channels.login_approvals` の両方が要ります。`true` にしてチャンネルがなければ、設定の確認で断ります。
- チャンネルは承認用(`channels.approvals`)と同じでもかまいません。決定してよい人だけが見られるチャンネルにしてください。
- 管理画面の「Discord settings」の「Post login approvals」と「Login approvals channel ID」でも変えられます。

### 投稿する内容

- ユーザー名、プロトコル、ターゲット(あれば)、接続元のアドレス、セキュリティキー、依頼の時刻(UTC)
- 「承認」「拒否」のボタンと、「ユーザーから伝えられたキーと同じときだけ承認する」旨の短い注意
- 名前とアドレスは、ほかの投稿と同じく伏せ字の規則を通し、メンション・書式・リンクにならないように加工します。
- パスワードなどの認証情報は載せません。セキュリティキーは照合のための値で、秘密ではありません。

### いつ投稿するか

- ログインに残っているのがブラウザー承認だけになったとき(パスワードや公開鍵など、ユーザーの認証ポリシーが求めるほかの要素がそろったとき)だけ投稿します。ほかの要素がまだなら投稿しません。
- エージェントのログインは投稿しません。
- 1 つの承認依頼につき 1 回だけ投稿します。再起動しても、複数ノードでも重複しません。
- オンにした時点でまだ待っている依頼も投稿します(まだ決められるため)。始まってから 10 分(ログインの承認を待つ上限)を過ぎた依頼は投稿しません。

### 誰が押せるか

押された時点で、次の **すべて** を満たす場合だけ決定します。

1. Warpgate のログイン用のボタンで、この bot のアプリケーションへの押下である(アプリケーション ID が、接続時に Discord が READY で伝えた ID と一致する)
2. サーバー(ギルド)の中で押された(ダイレクトメッセージでの押下は断る)
3. チャンネルが、その時点の `channels.login_approvals` と一致する
4. メッセージが、Warpgate がそのログインのために投稿したメッセージそのものである(投稿したチャンネルも一致する)
5. ログインの承認がオンで、依頼がまだ決まっておらず、残っているのがブラウザー承認だけで、エージェントのログインではない
6. 押した人の Discord アカウントを管理者が Warpgate のユーザーに紐づけていて(無効にされたアカウントは紐づけがないものとして扱う)、そのユーザーが管理ロールの「Sessions」の「Approve」(セッションの承認)の権限を持っている

Discord には、Slack の `team_id` にあたる「サーバーを 1 つに決める設定」はありません。チャンネル ID とメッセージ ID は Discord 全体で一意なので、3 と 4 の確認で、押下は Warpgate が投稿したサーバーのものに限られます。押したサーバーの ID は監査ログに残します。

自分のログインかどうかは問いません。5 と 6 の判定は、Slack 連携と同じ I/O のない関数 `warpgate_common::chat_approval_policy::check_login_decision` で行い、Kani がすべての入力について性質を確認しています(`security/kani/chat_login_approval.rs`)。

申請の「Approve」「Deny」ボタンも、3 と 4 と同じくチャンネルとメッセージを確かめます(上の「Discord で承認・却下できる申請」)。1 と 2(アプリケーションとサーバー)の確認は、ログインのボタンと、承認の取り消しのボタン(確認のボタンを含む。下の「承認の取り消し」)で行い、申請のボタンでは行いません。

### 決定

- 承認は、その 1 回の接続だけを通します(ブラウザーの「今回だけ」と同じ)。覚えさせる承認は Discord からはできません。
- 決定は、ブラウザーでの決定と同じ関数で記録します。まだ決まっていない依頼だけを更新するので、2 人が同時に押しても 1 回しか効きません。決定した人は依頼の行と監査ログに残ります。
- 決まると(Discord でもブラウザーでも)、投稿を書き換えて結果と決定した人を載せ、ボタンを外します。取り消しや期限切れのときは「決定なし」と書き換えます。
- 断った押下は、押した人にだけ見えるメッセージで理由を返します。

### 運用

1. ユーザーがログインすると、端末にセキュリティキーが表示されます。
2. ユーザーは、そのキーを管理者に伝えます(Discord 以外の手段でもかまいません)。
3. 管理者は、投稿のキーと伝えられたキーが同じことを確かめてから「承認」を押します。違えば「拒否」を押します。

### 監査ログ

- `SessionApprovalResolved1`: ブラウザーでの決定と同じ、承認・拒否の記録(決定した Warpgate ユーザーを含む)
- `ChatLoginDecision1`: 決めたログインのセッション、ログインしたユーザー、承認か拒否か、押したサーバーの ID と Discord ユーザー ID、対応する Warpgate ユーザー
- `ChatLoginDecisionRefused1`: 断った押下と理由(`wrong_app`、`not_in_guild`、`wrong_channel`、`wrong_message`、`no_such_login`、`unknown_presser`、`disabled`、`not_pending`、`not_ready`、`agent`、`unlinked`、`no_permission`)

## 承認の取り消し

ロールの申請やログインが承認されると(Discord のボタンでも、管理画面、Slack、ブラウザーでも)、承認を示す Discord のメッセージに返信を 1 つ付け、「承認を取り消す」ボタンを置きます。Slack 連携の「承認の取り消し」と同じ働きです。

- ロールの申請: 承認の投稿(「申請が承認されました」のメッセージ)への返信。申請のメッセージには付けません。
- ログイン: そのログインのメッセージへの返信。

承認の投稿がない承認には、返信を付けません(申請を Discord に投稿していない、承認の投稿ができなかった、その時点で連携が無効だった、など)。ほかのメッセージに代わりに付けることもしません。この機能より前に承認の投稿をした承認にも付けません。

返信は、スレッドではなくチャンネルの中の返信です。だれにも通知しません。

### 2 回押す

Discord のボタンには確認ダイアログがないため、取り消しには 2 回押します。

1. 返信の「承認を取り消す」を押すと、押した人にだけ見えるメッセージで、取り消すと何が起きるかと「取り消す」ボタンを返します。この時点では何も変えません。
2. その「取り消す」を押すと、取り消します。

確認は、その承認、その押した人、その確認のメッセージに結び付けて Warpgate に記録します。1 回だけ使え、**2 分** で期限が切れます。期限が切れた記録は消します。2 分は、取り消すと何が起きるかを読んで押すには足り、画面に残った確認が後から効くことはない長さとして選びました。どちらの押下も、押された時点で下の確認をすべて改めて行います。

### 誰が押せるか

1 回目も 2 回目も、押された時点で次の **すべて** を満たす場合だけ受け付けます。

1. この bot のアプリケーションへの押下である
2. サーバー(ギルド)の中で押された
3. チャンネルが、その時点の承認用チャンネル(ロールの申請)またはログインの承認のチャンネル(ログイン)と一致する。どちらも設定されていなければ、取り消しは無効として断る
4. メッセージが、Warpgate がその承認のために付けた返信そのものである(2 回目は、1 回目で返した確認のメッセージそのもので、同じ人が、期限内に押した)
5. 押した人の Discord アカウントを管理者が Warpgate のユーザーに紐づけていて(無効にされたアカウントは紐づけがないものとして扱う)、そのユーザーが次の権限を持っている
   - ロールの申請: 申請を決定する権限(「Ticket requests manage」)
   - ログイン: セッションの承認の権限(「Sessions」の「Approve」)

5 と、承認がまだ効いているかの判定は、Slack 連携と同じ I/O のない関数 `check_chat_cancel` と `check_login_cancel`(`warpgate_common::chat_approval_policy`)で行います。Kani がすべての入力について性質を確認しています(`security/kani/chat_cancel.rs`)。

### 何が起きるか

取り消しそのものは、管理画面や Slack と同じ関数で行います。

- ロールの申請: その承認で付与した分だけを取り消します。ほかの付与でまだ続いている分は残ります。そのロールがなくなって行き先に届かなくなったセッションは、すぐに閉じます。
- ログイン: その 1 つの接続がまだ開いていれば閉じ、「Web approval cache period」での使い回しも止めます。
- 承認済みのものだけを変えるので、2 人が同時に押しても 1 回しか効きません。

取り消すと(Discord でも、管理画面や Slack でも)、返信を「<取り消した人> が <時刻> に取り消しました」に書き換えてボタンを外します。承認の投稿(ログインではそのメッセージ)も「取り消し」の見出しと、取り消した人と時刻に書き換えます。ロールが別の付与で残るときは、その旨も載せます。管理画面の申請履歴では、状態が「取り消し済み」になります。

取り消すものがもうないとき(付与した期間が終わった、接続が終わって使い回しもない)は、ボタンを外して「終了しました」と書き換えます。それでも押下が届いたら「すでに終了しています」と返し、何も変えません。

### 監査ログ

- `TicketApprovalCancelled1`、`LoginApprovalCancelled1`: 管理画面や Slack での取り消しと同じ記録(場所の `via` は `discord`)
- `ChatApprovalCancel1`: 取り消した承認(`kind` と `ref_id`)、押したサーバーの ID と Discord ユーザー ID、対応する Warpgate ユーザー
- `ChatApprovalCancelRefused1`: 断った押下(1 回目と 2 回目のどちらも)と理由(`wrong_app`、`not_in_guild`、`wrong_channel`、`wrong_message`、`unknown_presser`、`no_such_approval`、`confirm_lapsed`、`not_your_confirm`、`disabled`、`already_cancelled`、`ended`、`unlinked`、`no_permission`)

## 1. Discord のアプリと bot を作る

1. <https://discord.com/developers/applications> で「New Application」を押し、名前を付けて作成します。[^getting-started]
2. 左の「Bot」を開き、「Reset Token」でトークンを発行してコピーします。トークンは一度しか表示されません。漏れたら同じ画面で作り直してください。[^getting-started]
3. 同じ「Bot」の画面で、次の項目を決めます。
   - 「Public Bot」はオフにすることを推奨します(他人が自分のサーバーに追加できないようにするため)。
   - スレッドの発言を記録する場合(`record_thread_comments: true`)だけ、「Privileged Gateway Intents」の **Message Content Intent** をオンにします。これがないと、bot が受け取る人間の発言の本文は空になります。[^message-content] 利用者 1 万人未満のアプリは、この画面でオンにするだけで使えます。[^privileged]
   - 他の Privileged Intents(Presence、Server Members)は不要です。
4. 「Interactions Endpoint URL」は **空のまま** にします。空なら、ボタンの押下は bot の Gateway 接続に届きます。[^interactions-gateway]

## 2. bot をサーバーに招待する

「OAuth2」→「URL Generator」で、scope に `bot` を選び、次の権限だけを付けます。

| 権限 | 用途 |
| --- | --- |
| View Channels | 投稿先チャンネルを見る |
| Send Messages | 通知を投稿する |
| Send Messages in Threads | スレッドで話す(スレッドでは Send Messages ではなくこちらが必要)[^threads] |
| Create Public Threads | 申請・報告ごとにスレッドを作る(`record_thread_comments` を使う場合) |
| Read Message History | 申請の投稿に返信する[^reply]、スレッドの履歴を読む |

権限の値は `309237713920` です(View Channels `1<<10`、Send Messages `1<<11`、Read Message History `1<<16`、Create Public Threads `1<<35`、Send Messages in Threads `1<<38` の和)。[^permissions] スレッドを使わない場合は、View Channels、Send Messages、Read Message History の `68608` で足ります。

以前の版から使っていて Read Message History を付けていない場合は、付け足してください。ないと、コマンドの一覧の返信が送れません(投稿とボタンは動きます。失敗はログに残ります)。

生成された URL を開き、招待先のサーバーを選びます。URL の形は `https://discord.com/oauth2/authorize?client_id=<アプリケーション ID>&scope=bot&permissions=309237713920` です。[^oauth2] 管理者権限(Administrator)は付けないでください。

## 3. チャンネルを作る

通知の種類ごとに、テキストチャンネルを作ります。例えば次の 5 つです。

- `#warpgate-承認`
- `#warpgate-警報`
- `#warpgate-定期検査`
- `#warpgate-脆弱性`
- `#warpgate-作業記録`

承認チャンネルは、決定してよい人だけが見られるようにするのが安全です。bot には各チャンネルで、上の表の権限を許可します。

チャンネル ID を取るには、Discord の「ユーザー設定」→「詳細設定」で「開発者モード」をオンにします。そのうえでチャンネルを右クリックし、「チャンネル ID をコピー」を選びます。人の Discord ユーザー ID も、同じように右クリックの「ユーザー ID をコピー」で取れます。

## 4. トークンを置く

トークンは設定ファイルにもリポジトリにも書きません。次のどちらかで渡します。

- **環境変数** `WARPGATE_DISCORD_BOT_TOKEN`
  - 既存の Slack/Discord Webhook と同じ扱いです。
  - systemd なら、権限 `0600` の `EnvironmentFile` に書くか、`LoadCredential` を使います。
- **秘密値のバックエンド**(Vault / OpenBao)
  - `discord.bot_token` に `secret://<backend>/<mount>/<path>#<field>` 形式の参照を書きます。
  - 参照以外(トークンそのもの)を書くと、連携は起動しません。
- **管理画面**(下の「管理画面で設定する」)

トークンはログにも、Discord に送る本文にも出しません。

## 5. 設定する

```yaml
external_host: gateway.example.net   # リンクの基点(または discord.admin_url)
discord:
  enabled: true
  # bot_token: "secret://vault/kv/warpgate/discord#token"   # 環境変数を使うなら書かない
  channels:
    approvals: "100000000000000001"   # 有効な間は必須
    alerts: "100000000000000002"
    periodic_checks: "100000000000000003"
    vulnerabilities: "100000000000000004"
    work_logs: "100000000000000005"
    # login_approvals: "100000000000000006"   # ログインの承認(posts.login_approvals: true も要る)
  # posts:                             # 書かなければ、チャンネルを設定した種類がオン
  #   work_logs: false                 # チャンネルはそのままで止める
  # alert_events: [SshChannelDenied1, AgentRequestRefused1, ...]   # 既定の一覧を変える場合
  record_thread_comments: true         # Message Content Intent が必要
  # proxy: http://127.0.0.1:3128       # 下の「プロキシ経由で動かす」を参照
  language: ja                         # bot が表示する言語。en(既定)か ja
```

`discord.admin_url` を書かなければ、`https://<external_host>/@warpgate/admin` をリンクの基点に使います。

`discord.language` は、bot が Discord に表示する文の言語です。`en`(英語、既定)と `ja`(日本語)があります。

- 対象は、通知の本文、ボタンの文字、スレッド名、ボタンを押した人への返答(断った理由を含む)です。
- 英語のままのもの:監査ログのイベント名と項目、Warpgate のログ、ボタンの custom_id、記録として残る値(Discord から却下した申請の理由 `Denied from Discord` など)、ターゲット名・ユーザー名・ID などの名前。
- 設定を読み直した後に投稿するメッセージと返答から、新しい言語になります。投稿済みのメッセージの文は、Warpgate が次にそのメッセージを書き換えるまで、投稿したときのままです。書き換えるとき(ログインの結果、承認の取り消し、申請のロールが変わったときなど)は、その時点の言語で作り直します。申請が決まったときは、申請のメッセージのボタンを外すだけで、文は書き換えません。

`discord:` の変更は、Warpgate が設定ファイルを読み直した時点から、再起動なしで効きます。ボタンの判定は押された時点の設定で行い、通知の投稿先もその時点の設定に従います。トークン、`record_thread_comments`(Gateway の Intent が変わる)、`proxy` が変わると、Discord に接続し直します。

管理画面の「暗号」(cryptography)の「耐量子暗号の強制」で「Discord」をオンにすると、Discord への接続(REST API と Gateway の WebSocket。プロキシ経由も含む)は、耐量子の鍵交換ができなければ断ります。既定はオフで、そのときは相手が対応していれば耐量子、しなければ従来の方式でつなぎます。切り替えると、Discord に接続し直します。

同じ設定は管理画面でも変えられます(次の節)。

## 管理画面で設定する

「Manage」→「Discord settings」で、この連携の設定とトークンを変えられます。サーバーにログインする必要はありません。

- **どの値が効くか**(設定ごとに決まります)
  - 管理画面で保存した値があれば、それが効きます。
  - 保存していない設定は、設定ファイルの値(ファイルに書いていなければ既定値)が効きます。
  - 画面には、設定ごとに値の出どころ(「保存済み」か「設定ファイル」)を表示します。「設定ファイルに戻す」で保存した値を消すと、ファイルの値に戻ります。
  - 管理画面で変えられる設定:`enabled`、`language`、`channels.*`、`posts.*`、`alert_events`、`record_thread_comments`、`proxy`、`admin_url`。以前保存した `chat_approval.*` の値は無視します。
  - 種類のスイッチ(「アラートを投稿」など)は、効いている状態(オンかオフか)を表示します。スイッチを保存していなければ、チャンネルの有無で決まる状態を表示します。
- **トークン**(bot トークン)
  - 効くのは、管理画面で保存したもの、なければ設定ファイルの `secret://` 参照、なければ環境変数の順です。
  - 保存したトークンは、他の資格情報と同じく、`WARPGATE_ENCRYPTION_KEY` が設定されていればデータベースの中で暗号化します。鍵の入れ替えのときも他の資格情報と一緒に暗号化し直します。
  - `WARPGATE_ENCRYPTION_KEY` を設定していなければ、管理画面で保存したトークンは、他の資格情報と同じく暗号化せずにデータベースに保存されます。
  - 書き込み専用です。管理 API も画面も、トークンを返しません。返すのは「設定されているか」と「出どころ」(保存済み・設定ファイル・環境変数・未設定)だけです。ログにも監査ログにも出しません。
- **反映**
  - 保存すると、再起動なしで効きます。トークンや接続のしかたに関わる設定(`record_thread_comments`、`proxy`)が変わると、接続し直します。
  - 接続し直したときや止めたときは、前の接続が処理中のボタンでは何も決定しません(申請は保留のままです)。
  - 他のノードは、数秒以内に新しい値に切り替わります。
  - 効いている設定が使えないとき(形式の誤り、トークンがないなど)は、連携を止め、理由を画面に表示します。弱い確認に切り替えて動き続けることはしません。
  - 設定ファイルの `secret://` 参照から読んだトークンは、保存の直後と 1 分ごとに読み直します。接続中に読み直せなくなったときは、前に読んだトークンで接続を続け、問題を画面に表示します。その間、新しい接続は作りません。
  - 画面の状態表示は、応答したノードのものです。
  - Gateway に接続できずに再試行している間(Gateway の URL を取得できない、接続できない、Hello が届かない)は、状態表示にその旨を出します(トークンや URL は出しません)。接続できる(READY か RESUMED が届く)と消えます。
- **確認**
  - 保存の前に、設定ファイルと同じ確認(ID の形式、URL の形式など)をします。通らない値は保存しません。
  - オフにする保存は、設定ファイルにだけある問題では断りません(オフにはいつでもできます)。管理画面で保存する値は、オフのときも確認します。
- **権限**
  - 画面の表示と変更には「Edit configuration」(設定の編集。インスタンス全体の設定の権限)が要ります。
  - 変更は、監査ログに `ChatSettingsChanged1` として、変更した人と、保存した設定・戻した設定の名前(値は含めません)が残ります。

## 予期しないエラーで止まったとき

連携の中のループがパニックで止まると、監査ログに `BackgroundTaskStopped1`(何が起きたか、ソースの場所、呼び出しの経路)を書き、画面の状態を「停止」にして、時刻・場所・メッセージの先頭を表示します。連携の残りのループも止めます。自動では動かし直しません。原因を確かめてから、画面の「Start again」(再開)で動かし直します。詳しくは [background-tasks.md](background-tasks.md) を見てください。

## 6. Discord アカウントを紐づける

管理画面の「Manage」→「Discord」で、Discord のユーザー ID と Warpgate のユーザーを紐づけます。

- 操作には「Admin roles manage」の権限が要ります。紐づけは、その人に Warpgate の権限で決定させることと同じ意味を持つためです。
- エージェントは紐づけられません。
- 解除(「Unlink」)は、確認してから行います。
- 紐づけと解除は、監査ログに `DiscordUserLinked1` / `DiscordUserUnlinked1` として残ります。

## 7. スレッドの発言の記録

`record_thread_comments: true` にすると、bot は申請と報告のメッセージそれぞれにスレッドを作ります。人がそこに書いた内容は、次の情報と一緒に Warpgate に記録されます。

- 発言者の Discord ID
- 紐づけ先の Warpgate ユーザー
- 時刻
- 本文(4000 文字まで)

bot 自身の発言、他の bot や Webhook の発言、それ以外のチャンネルの発言は記録しません。報告への発言は、管理画面の報告の詳細画面に表示されます。申請への発言は、管理 API(`GET /discord/comments?kind=ticket_request&ref_id=<申請 ID>`)で読めます。読むのに要る権限は、それぞれの元と同じです。申請への発言は `ticket_requests_manage`、報告への発言は `sessions_view` の権限が要ります。

## 8. プロキシ経由で動かす

Warpgate を動かすマシンから直接インターネットに出られないようにし、通信先を絞った HTTP プロキシだけを通す構成にできます。Slack 連携の `slack.proxy` と同じ働きです。

```yaml
discord:
  proxy: http://127.0.0.1:3128
```

- `proxy` を書くと、REST API も Gateway の WebSocket(Resume の接続を含む)も、**すべて** このプロキシに `CONNECT` で接続を頼みます。プロキシが断ったり止まっていたりしても、直接の接続には切り替えません(失敗としてログに出し、間を空けて再試行します)。
- TLS は Warpgate と Discord の間で結びます。プロキシは中身を見ません。証明書の確認も、プロキシがないときと同じです。
- 書かなければ直接接続します。`HTTPS_PROXY` などの環境変数は、どちらの場合も使いません。
  - 以前の版は、REST の接続にだけ、これらの環境変数のプロキシを使っていました(HTTP クライアントの既定の動き)。今の版は使いません。環境変数でプロキシを指定していた場合は、`proxy` に書いてください。
- 書けるのは `http://ホスト:ポート` だけです(認証情報、パス、`https://`、`socks5://` は不可)。
- 管理画面の「Discord settings」の「Proxy」でも変えられます。

プロキシで許可する必要がある接続先は次のとおりです。すべてポート 443 です(`https://` と `wss://` の既定のポート。Discord の文書にポート番号の記載はありません)。

| 接続先 | 用途 |
| --- | --- |
| `discord.com` | REST API(`https://discord.com/api/v10/`)。投稿・編集・スレッド作成、ボタンへの応答(interaction callback、followup)、Gateway の URL の取得(`GET /gateway/bot`)[^api-base][^callback] |
| `gateway.discord.gg` | Gateway の WebSocket(最初の接続)[^get-gateway] |
| Resume 用のホスト(下記) | Gateway の WebSocket(切れた後の Resume)[^resume] |

- Gateway の URL は固定ではありません。bot は接続のたびに `GET /gateway/bot` で受け取ります。Discord の文書の例は `wss://gateway.discord.gg/` で、この値は呼ぶたびに同じとは限らないと書かれています。[^get-gateway]
- Resume の接続先は、Discord が接続の最初(READY)に渡す `resume_gateway_url` です。Discord の文書は、ホスト名の形を示していません。[^resume]
  - **推測(文書による確認なし)**:`gateway-us-east1-b.discord.gg` のような、`discord.gg` 配下の地域ごとのホスト名になると考えています。正規表現で書くなら `^gateway(-[a-z0-9-]+)?\.discord\.gg$` が候補です。
  - Resume の接続先が許可されていないと、Resume の接続は失敗し続けます。今の版は、そのとき `gateway.discord.gg` からの接続に戻らないので、Gateway は止まったままになります(ボタンとスレッドの発言の記録が止まります。通知の投稿は REST なので続きます)。プロキシのログに拒否されたホスト名が出たら、それを許可に加えてください。
- bot は画像などの CDN(`cdn.discordapp.com` など)には接続しません。

## 動作の詳細

- **配信の仕組み**
  - Warpgate の表(申請、チケット、監査ログ、報告)を数秒ごとに走査し、保存した位置から先の出来事を送信待ちの列に入れて投稿します。Discord で決定されたときは、すぐにメッセージを更新します。
  - 出来事 1 件につき 1 回だけ投稿します。再起動しても、重複も取りこぼしもしません。
  - ログの保存(「Log storage」)が止まっていた間に記録された警報は、保存が再開してログが書き込まれたときに投稿します。警報をオフにしていた間の出来事は、そのときも投稿しません。
  - 同時に送信待ちになっている警報は、出来事が起きた順に投稿します。ただし、失敗して送り直す投稿は、それより新しい警報の後になることがあります。
  - 有効にした時点より前の出来事は投稿しません。
  - 短い間に大量の出来事があっても、走査は 1 回で窓の中の全件を読み、位置を進めます(止まりません)。
- **オンにしたとき過去を流さない仕組み**
  - 走査する表ごと(申請、監査ログ、報告)に「どこまで読んだか」の位置をデータベースに保存しています。種類ごとに、最後にオフだった時刻(下限)も保存しています。
  - 種類がオフの間は、走査のたびにその位置と下限を現在の時刻へ進めます。連携全体が無効の間も、数秒ごとにすべての位置と下限を進めます。
  - オンになった後の走査は、位置から少し(60 秒)さかのぼって読みますが、下限より前には戻りません。したがって、オフの間の出来事は送信待ちの列に入りません。
  - 判定は数秒ごとの走査の時点で行うため、切り替えの直前・直後の数秒の出来事は、どちらに入ることもあります。
  - オフにした後も送信待ちの列に残っていた投稿は、送る時点の設定で確かめ、オフなら送りません。
  - 設定が確認を通らずに止まっている間は、位置を進めません。直した後、止まっていた間の出来事を投稿します。
  - 複数ノードで、ノードごとの設定ファイルが食い違う(あるノードでは無効、別のノードでは有効)と、無効のノードが位置を進めるため、有効なノードの投稿が抜けることがあります。設定はノード間でそろえてください。
- **失敗したとき**
  - 間隔を空けて再試行し、20 回で諦めます。
  - 諦めた投稿は、送れた投稿とは別に記録し、ログにエラーとして残します。再試行はしません。直近 7 日間に諦めた件数が 1 件以上あれば、設定画面に「Posts given up (last 7 days): <件数>」(日本語表示では「送信を打ち切った投稿（直近 7 日間）：<件数> 件」)と表示します(全ノードの合計)。
  - 返信は、送れた部分を記録しながら送ります。再試行では、送れた部分を書き換え、残りを送ります。分け方が減った場合は、余った返信を消します(bot が消すのは自分の投稿だけです)。古いボタンが押されたときの返信の書き換えに失敗した場合も、ログに残して再試行します。
  - Discord の速度制限(HTTP 429)には、指示された秒数だけ待って従います。[^rate-limits]
- **Gateway との接続**
  - 心拍と再接続(Resume)の手順は Discord の仕様に従います。
  - 接続を開いてから 20 秒以内に Hello が届かなければ、接続を捨てて通常の再接続に移ります(ログに記録します)。
  - トークンの拒否(4004)や Intent の拒否(4013/4014)では、再接続を繰り返さずに止まります。Discord の接続回数制限を使い切らないためです。[^gateway][^close-codes]
  - Gateway が止まっても通知の投稿は続きます。ボタンとスレッドの記録だけが止まります。
- **複数ノード**
  - 送信待ちの列は取り合いになっても 1 回しか投稿しません。
  - ただし Gateway 接続はノードごとに張るため、`discord.enabled` は 1 ノードだけで有効にしてください。

## 出典(Discord 公式文書、2026-12-02 に確認。返信と上限は 2026-12-06 に確認)

[^interactions-gateway]: Interactions の受け取りは既定で Gateway 経由で、その場合 Interactions Endpoint URL は不要。応答は HTTP で 3 秒以内に返す。<https://docs.discord.com/developers/interactions/overview#preparing-for-interactions>、<https://docs.discord.com/developers/interactions/receiving-and-responding#interaction-callback>
[^getting-started]: アプリの作成とトークンの発行。<https://docs.discord.com/developers/quick-start/getting-started>
[^message-content]: Message Content Intent がないと、利用者が入力した内容の欄は空で届く。<https://docs.discord.com/developers/events/gateway#message-content-intent>
[^privileged]: 利用者 1 万人未満のアプリは、Developer Portal で有効にすれば Privileged Intents を使える。<https://docs.discord.com/developers/events/gateway#privileged-intents>
[^threads]: スレッドで話すには Send Messages in Threads が必要。<https://docs.discord.com/developers/topics/threads#permissions>
[^permissions]: 権限のビット値。<https://docs.discord.com/developers/topics/permissions#permissions-bitwise-permission-flags>
[^oauth2]: bot の招待 URL。<https://docs.discord.com/developers/topics/oauth2#bot-authorization-flow>
[^rate-limits]: HTTP 429 と `retry_after`。<https://docs.discord.com/developers/topics/rate-limits#exceeding-a-rate-limit>
[^gateway]: 接続、心拍、Resume、送信の上限。<https://docs.discord.com/developers/events/gateway>
[^close-codes]: 再接続してはいけない切断コード(4004、4010〜4014)。<https://docs.discord.com/developers/topics/opcodes-and-status-codes#gateway-gateway-close-event-codes>
[^reply]: 返信は `message_reference` に返信先のメッセージ ID を入れて送る。返信を送るには、Send Messages に加えて Read Message History の権限が要る。<https://docs.discord.com/developers/resources/message#create-message>
[^api-base]: REST API の基点は `https://discord.com/api`(版を付けて `/api/v10`)。<https://docs.discord.com/developers/reference>(2026-12-06 に確認)
[^callback]: ボタンへの応答の URL は `https://discord.com/api/v10/interactions/<id>/<token>/callback`。<https://docs.discord.com/developers/interactions/receiving-and-responding>(2026-12-06 に確認)
[^get-gateway]: Get Gateway / Get Gateway Bot の例は `wss://gateway.discord.gg/`。Get Gateway Bot の値は呼ぶたびに同じとは限らない。<https://docs.discord.com/developers/events/gateway>(2026-12-06 に確認)
[^resume]: `resume_gateway_url` は Resume に使う WebSocket の URL で、READY で受け取る。使わないと切断が増える。ホスト名の形の記載はない。<https://docs.discord.com/developers/events/gateway>(2026-12-06 に確認)
[^message-limit]: メッセージの本文は 2000 文字まで。<https://docs.discord.com/developers/resources/message#create-message>
