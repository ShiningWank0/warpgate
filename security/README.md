# セキュリティ検証

`Security invariants` ワークフローは、Pull Request、`main` への push、
および手動実行で次のチェックを実行します。

| チェック | 検証する性質 |
| --- | --- |
| Kani | 有効期限の瞬間に失効し、失効済み・残回数がゼロのチケットは消費できる状態にならない |
| Kani | 短期専用モードは、発行時刻以降で設定上限内の有限期限と残り1回を必要とする |
| Kani | 1回分の消費後、返却を行わない限り同じチケットを次の判定で消費できない |
| Kani | 接続先の認証完了を検知した時点が SSH の開通期限以降なら、利用中への切り替えを拒否する |
| Kani | 接続完了イベントが重複しても利用中の期限は延長せず、期限を計算できない場合はエラーにする |
| Kani | SSH チャネルポリシーで許可していない種類（シェル、exec、SFTP、ポート転送など）は、どの入力でも許可されない。制限付きのポリシーは分類できない要求を拒否し、「exec のみ」は exec 以外をすべて拒否する |
| Kani | ターゲット選択メニューで受け付けた要求は、選択したターゲットのポリシーで再確認し、許可されない種類があれば選択を拒否する |
| Kani | MFA ポリシーが TOTP を要求するときは、TOTP と別の有効な認証情報を両方必要とする |
| Kani | ブラウザー承認による MFA には、その承認の検証を必要とする |
| Kani | MFA で足りない要素があるときは、求める要素が必ず 1 つ以上あり、TOTP とは別の要素が必要なのにそのユーザーとプロトコルで出せるものがなければログインを拒否する（受け入れも、何も求めない要求もしない） |
| Rust | アカウントの認証ポリシーと MFA を組み合わせ、TOTP 単独を拒否し、検証済みのブラウザー承認を扱える。TOTP しか持たないユーザーは、Web では拒否され、SSH・RDP・VNC ではブラウザー承認を求められ、TOTP だけでは受け入れられない |
| Kani | SFTP 監査のパーサの、長さ・上限・表の大きさについての判定（`sftp_rules.rs` の関数）は、引数のすべての値で、オーバーフローせず、取り出す範囲がデータの中にあり、表が上限を超えず、規則どおりのときだけ拒否する。最初のエラーの後は、どの呼び出しも中の処理を実行せずに拒否する。長さ付きの文字列の読み取りは 8 バイトまでの任意の入力でバイトの扱いまで確認する（詳しくは下の「SFTP 監査のパーサ」） |
| Rust | SFTP 監査のパーサは、2500〜5000 組の要求と応答からなるランダムなセッション（表を 1024 件まで埋め、パス・ハンドル・パケットを上限ちょうどにする）を変更前の実装と同じイベントで同じ順に報告し、同じ区切りで止まり、上限を 1 つ超えた所でちょうど拒否する。壊したストリームでも、壊れる前までは同じに報告する。各上限ちょうどと 1 つ超え、読み書きと名前の変更で記録する項目、エラー後の停止は名前付きのテストでも確認する |
| Kani | ロールの申請ができるのは、申請が有効で、管理者が申請できるようにしたロールを、その条件のロールを持ち、まだそのロールを持たない人（エージェントも同じ）が申請した場合だけ。承認は同じ設定を読み直し、満たさなければ承認しない |
| Kani | 申請の期間は常に正で、上限（ロールの上限と全体の上限の小さい方）を超えない。承認時の期間は申請の期間とその時点の上限の両方を超えない。承認は付与済みの期限を縮めず、期限のない割り当てに期限を付けず、期限付きの割り当てを期限なしにしない |
| Kani | 有効期限のあるエージェント認証情報はその瞬間から使えず、ないものは失効させるまで使える。発行時の有効期限は指定すれば未来に限り、`agents.credential_max_lifetime` を設定したときは必須かつ上限以内に限る |
| Kani | エージェントの報告は、題名が空でなく 1 行で上限以内、本文が 32 KiB 以内かつ JSON にした長さが 48 KiB 以内で NUL を含まず、保存件数が上限未満の場合に限って受け付け、条件をすべて満たせば必ず受け付ける。JSON にした長さの測り方（`json_string_bytes`）が serde_json と一致することは Rust のテストで確かめる |
| Kani | Slack・Discord のボタンで決定できるのは、連携が有効で承認用チャンネルがあり、未決定で期間付きの申請を、紐づけ済みで申請を決定する権限を持つ人が押した場合だけ（申請者本人かどうかは問わない）。各条件を 1 行ずつ壊した変異はすべて証明で検出される |
| Kani | Slack と Discord のボタンでログインのブラウザー承認を決定できるのは、ログインの承認がオンで、未決定で、残りがブラウザー承認だけの、エージェントでないログインを、紐づけ済みでセッションを承認する権限を持つ人が押した場合だけ（自分のログインかどうかは問わない）。オフなら何も投稿も決定もしない。各条件を 1 行ずつ壊した変異はすべて証明で検出される |
| SQLite | 承認すると申請者にロールが付き、その期限は承認時刻に期間を足した時刻。期限のない割り当ては縮めない。期限切れの付与は新しい承認で付け直す。承認時に設定を読み直す。ターゲットへの申請は承認しない |
| SQLite | Slack・Discord の承認ボタンの値には、投稿で見せたロールの中身（名前、説明、ターゲット名とそのうち申請者がすでに使えるもの、コマンドとコマンド行、任意のコマンド、シークレットのマスク、重いロールかどうか（手で付けた指定か、任意のコマンドかマスクなし））のダイジェストが入る。押した時点のロールがそれと 1 か所でも違えば承認せず、何も付与しない（変更の種類ごとに確認）。ダイジェストのない古いボタンも承認しない |
| Kani | 登録コマンド: ターゲットでの権限は、そのターゲットを含む持っているロールすべての和（「任意のコマンド」はどれか 1 つにあれば付き、伏せ字はどれか 1 つが外していなければ残る）。ロールが 1 つもなければ何も許さない |
| Kani | 登録コマンド: 「任意のコマンド」がなければ、通るのは exec だけで、それも割り当てた登録コマンドに限る |
| Kani | 登録コマンド: 宣言した引数はちょうど 1 回ずつ与えられ、重複・不足・未知の引数は拒否される |
| Kani | 登録コマンド: 定義の各要素は argv のちょうど 1 要素になり、引数の値はその要素の中にだけ入る（固定長の小さな配列で検証） |
| Kani | 登録コマンド: 使える文字はどれも、sh・bash・zsh・dash・fish・csh で特別な意味を持たない。各要素を単一引用符で囲んで空白でつないだ行をシェルが読むと、確かめた argv そのものに戻る。空の要素を含む argv からは行を作らない（Kani は 2 バイトの要素 2 個で行の形を 1 バイトずつ確かめ、ほかの形の読み戻しは乱数の Rust のテスト） |
| SQLite | エージェントは SSH で登録済みの公開鍵だけでログインでき、人に 2 つ目の要素が要る設定でも要らない。パスワード・ワンタイムコード・ほかの認証情報、Web、公開鍵を受け付けない入口ではログインできない。無効にした入口は人と同じく効く。人のログインは変わらない。有効期限のない認証情報も、使える認証情報の上限（2 つ）に数える |
| SQLite | エージェントの報告は件数上限を超えて保存されず、他のエージェントの申請やセッションを参照できない。エージェントを削除しても報告は残り、保存期間を過ぎた報告は削除される |
| 模擬 Discord | 通知にメンション・書式・リンクが効かず、トークンが含まれない。同じ申請への同時の承認・却下は 1 回だけ効き、紐づけのない人・権限のない人・対象外の申請の押下、承認用チャンネルの外や、その申請のために投稿したメッセージ以外での押下は断られ、権限を持つ申請者本人の押下は通る。承認の取り消しは 2 回の押下で効き、2 回目は同じ人が、確認のメッセージそのものを、期限内に 1 回だけ押したときに限る（同時の押下でも 1 回）。スレッドの発言は bot 自身や他の場所の発言を除いて記録される |
| SQLite | 事前検証後に有効期限や残回数が変わっても、消費時の状態を使う |
| SQLite | 並行した消費の成功は1回 |
| 変異テスト | 判定を1行だけ壊した版（`security/kani/mutations.tsv`）では、対応する Kani の検証が必ず失敗する |
| Rust | セッションの中身を読む端末エミュレータ（シェルコマンドの検出、録画のスナップショット）の中で失敗が起きても、そのチャネル（録画）の検出（スナップショット）が止まり監査イベントが 1 つ出るだけで、通信・録画・SFTP の監査・他のチャネルは続く |
| ソース検査 | ゲートウェイのコードはプロセスを起動しない（除外は下の「プロセスを起動しない」を参照） |
| Kani | 端末エミュレータに渡すバイト列の制限: どの状態・どのバイトでも、パニックせず、制御シーケンスの数値の引数は 1024 以下、文字列シーケンスの本体は 1024 バイト以下に収まり、1 バイトの入力に対する出力は 5 バイト以内。それ以外のバイトは変えずに渡す |
| Kani | シークレットのマスク: 照合器（`Masker`）は、登録した値の中のバイトをすべて伏せて連なりごとに置き換えを 1 つ、連なりの終わりに出し、ほかのバイトはそのまま順に送る。置き換えは、連なりの中の出現がすべて同じ置き換える文字を持てばその文字、違えばマーカー（使える文字のない値はマーカーを持つものとして扱う）。保留は最長の値の長さまでで、終わりには残らない（照合表・保留・出力を固定長の配列に置き換え、値を固定した 3 組、置き換える文字のすべての組み合わせ、4 バイトの全入力で検証） |
| Rust | シークレットのマスク: 照合表（`Patterns`）を含む照合全体が、2 文字で 3 バイトまでの値 1〜2 個（置き換える文字がマーカー・同じ・違う）、5 バイトまでの全入力、2 つに分けるすべての位置で定義どおり。乱数の値・置き換える文字・入力・分割でも同じ。登録が変わったとき（`rebase`）の置き換える文字の扱い。置き換える文字の検査と、名前から作る既定（`[名前を大文字にしたもの]`、`Replacement::of`） |
| Kani | 録画の暗号化: 暗号化を有効にしていれば、録画が平文になることはない。鍵が 1〜2 個ですべて有効なときだけ暗号化し、鍵がない・多すぎる・無効な鍵があるときは録画（とセッション）を拒否する。無効にしていれば従来どおり平文 |
| SQLite | 録画の暗号化: ローカルと S3 のどのファイルも、登録したどちらの鍵でも、書いた内容そのものに復号できる。セッション中も終了後も、ディスクのファイルと S3 に送ったパートに、書いた内容の 16 バイトの並びが現れない。鍵がなければ録画の行もファイルも作らない。サービスの停止（SIGTERM と同じ経路）ですべてのファイルを最後まで書く |
| ソース検査 | 録画の暗号化: ゲートウェイのコードが名指しする age クレートの API は、X25519 の公開鍵あてに暗号化するものだけ |

```mermaid
flowchart LR
    A["チケットの事前検証"] --> B["DB トランザクションで行をロック"]
    B --> C["現在時刻で Rust の使用判定を実行"]
    C -->|許可| D["使用を確定して認可を返す"]
    C -->|拒否| E["認可を返さない"]
    C -. 同じソースを読み込む .-> F["Kani で全入力を検証"]
    B -. 実際の SQLite で実行 .-> G["競合・期限・承認条件の回帰テスト"]
    H["SSH 接続先の認証完了を検知"] --> I{"単調時計で開通期限を再確認"}
    I -->|期限前| J["利用中の期限に切り替える"]
    I -->|期限以降| K["トランスポートを切断"]
    I -. 同じソースを読み込む .-> F
    L["SSH のチャネル・要求"] --> M{"ターゲットのチャネルポリシー"}
    M -->|許可| N["ターゲットへ転送"]
    M -->|拒否| O["SSH の失敗応答と監査イベント"]
    M -. 同じソースを読み込む .-> F
    P["ロールの申請・承認"] --> Q{"申請の判定"}
    Q -. 同じソースを読み込む .-> F
    Q --> B
```

## セキュリティ判定の一覧

フォークが行う、または依存するセキュリティ上の判定と、その確認方法です。
「Kani」は全入力についての証明、「SQLite」は実際の DB を使う Rust テスト、
「Rust」は単体テスト、「e2e」は `tests/` の結合テスト（CI の `Test`）です。

| 判定 | 判定する場所 | 確認方法 |
| --- | --- | --- |
| ターゲットへのチケットを新しく作らない（管理 API の作成は誰に対しても 403 で、`TicketCreationRefused1` を残す。プログラムのコードはチケットの行を組み立てず、挿入もしない） | `warpgate-admin/src/api/tickets_list.rs` の `api_create_ticket`。コードの検査は `security/no_ticket_insert.py`（CI の `No ticket is written by program code`） | ソースの検査とそのテスト、e2e（`test_ticket_creation_refused.py`）。以前の版のターゲットへの申請は承認できない（SQLite、`security_invariant_a_request_for_a_target_never_becomes_a_ticket`） |
| チケットの使用（期限、残回数、1回の消費） | `warpgate-common/src/ticket_policy.rs` の `decide_redemption` を行ロック下で呼ぶ | Kani、SQLite、e2e |
| 短期専用モード（有限期限、残り1回、上限以内の寿命） | 同上（`max_ttl`） | Kani、SQLite、e2e |
| 短期専用モードで Web SSH を無効化 | `warpgate-web-ssh/src/manager.rs` | なし（テストなし） |
| SSH の開通期限と利用中の期限 | `warpgate-protocol-ssh/src/server/session_deadline.rs` | Kani、e2e |
| 期限切れの強制切断 | `warpgate-protocol-ssh/src/server/session.rs`（`close_at_deadline`） | e2e。証明の範囲外 |
| SSH チャネルポリシー（種類ごとの許可） | `warpgate-common/src/ssh_channel_policy.rs` | Kani、Rust |
| 要求とチャネルの種類の対応、拒否応答 | `warpgate-protocol-ssh/src/server/russh_handler.rs`（`policy_kind`、`refuse`） | Rust、e2e。証明の範囲外 |
| メニュー経由の要求の再確認 | `warpgate-protocol-ssh/src/server/channel_policy.rs` と `ssh_channel_policy.rs` の `first_refused` | Kani（`first_refused`）、Rust、e2e |
| SFTP 監査のパーサ（パケットの区切り、要求と応答の対応、表の上限、エラー後の停止） | `warpgate-protocol-ssh/src/sftp_parser.rs`。`sftp_audit.rs` の `SftpAudit` が `Session::observe` を呼び、`channel_audit.rs` の `observe_sftp` はエラーでパーサを捨て、通信はそのまま転送する | Kani（`sftp_audit`。判定の関数とエラー後の停止はすべての値、文字列の読み取りは 8 バイトまで）、clippy の禁止設定、Rust（上限ごとのテスト、ランダムテスト、変更前の実装との比較、`ChannelAudit` のテスト）。パケットの区切り、要求と応答の解析、表の操作は Rust のテストだけ。監査イベントの書き出し（`tracing`）と表示用の文字列への変換は証明の範囲外 |
| ロールを申請できるか（`may_request_role`） | `warpgate-common/src/ticket_request_policy.rs`。申請時と申請できるロールの一覧で使う。人とエージェントで同じ | Kani、Rust、SQLite、e2e |
| 申請できるロールの設定の変更 | `warpgate-admin/src/api/requestable_roles.rs`（`AccessRolesAssign` 権限、監査イベント `RequestableRoleChanged1`） | e2e。証明の範囲外 |
| エージェント認証情報が届く API（許可リスト） | `warpgate-common/src/agent_policy.rs` の `agent_endpoint` | Rust（登録済みの全ルートを巡回）、e2e。文字列の照合なので証明の範囲外 |
| エージェント認証情報の有効期限 | `agent_policy.rs` の `credential_is_current`、`check_credential_expiry` | Kani、SQLite |
| エージェントのログイン（SSH の登録済み公開鍵だけ。2 つ目の要素なし。無効にした入口は効く） | `warpgate-common/src/auth/policy.rs` の `AgentKeyPolicy`、`warpgate-core/src/config_providers/db.rs` の `user_for_login`、`get_credential_policy` | Rust（SQLite）、e2e |
| `warpgate-agent` の ssh 設定（ホスト鍵の固定、鍵エージェントと転送なし、接続の共有） | `warpgate-agent/src/ssh.rs` の `render_config`、`prepare_control_dir` | Rust（手元の OpenSSH の `ssh -G` で読ませる）、e2e |
| Slack・Discord のボタンで申請を決定できるか | `warpgate-common/src/chat_approval_policy.rs` の `check_chat_decision`。投稿時と押下時の両方で使い、決定は管理画面と同じ関数で行う | Kani、Rust、模擬 Slack・模擬 Discord |
| Slack と Discord のボタンでログインのブラウザー承認を決定できるか | `chat_approval_policy.rs` の `check_login_request`（投稿）と `check_login_decision`（押下）。決定はブラウザーと同じ記録の関数で、表示中の依頼の行が保留中のときだけ更新する（1 回だけ、承認はその接続 1 回だけ） | Kani、Rust、模擬 Slack、模擬 Discord。DB の条件は証明の範囲外 |
| ログイン状態の期限（作成から `TIMEOUT`（10 分）を過ぎたログイン状態は、削除される前でも、読み取るときにないものとして扱う。接続が持ち続けている状態でも、その後の承認、記憶された承認、パスワード、ワンタイムパスワードではログインさせず、`UserAuthenticationFailed`（理由 `login timed out`）を状態ごとに 1 回残す） | `warpgate-core/src/auth_state_store.rs` の `entry_expired`。`get`・`contains_key`・`is_current` は `live` だけを通る。接続が持つ状態は `Services::refuse_timed_out_login` で確認する（記憶された承認、SSH の `try_auth_eager`、デスクトップの `run_hold_screen`、`db_auth.rs`）。`create` のタスクは `entry_expired` で確認する | Rust（`an_entry_past_its_timeout_reads_as_absent`、SSH・デスクトップ・DB プロトコルの期限の前後のテスト）、SQLite（`security_invariant_an_approval_after_the_login_state_timeout_does_not_log_in`、`security_invariant_a_late_approval_does_not_log_in_a_held_login_state`） |
| エージェントの報告の受け付け（題名・本文の上限、件数上限） | `agent_policy.rs` の `check_report`。件数は書き込みと同じトランザクションで、エージェントの行をロックしてから数える（PostgreSQL・MySQL は `FOR UPDATE`、SQLite は書き込みトランザクションが他の書き込みを待たせる） | Kani、Rust、SQLite（同時投稿のテスト）、e2e。PostgreSQL・MySQL での同時実行はテストしていない |
| 申請の期間の検証（60秒以上、上限以下、監査ログの保存期間以下、必ず期限がある） | `ticket_request_policy.rs` の `requested_duration`、`max_duration`、`shown_maximum`。保存期間は設定中の値（`setting_overrides::log_from`）を読む | Kani、Rust、SQLite、e2e |
| 承認時の期間の再上限（その時点の上限、申請から監査ログの保存期間が過ぎる時刻まで。残りが60秒未満なら拒否） | `ticket_request_policy.rs` の `grant_duration` | Kani、SQLite |
| 承認が有効な申請を保存期間の削除で消さない | `warpgate-core/src/db/mod.rs` の `cleanup_db`（削除の文に、有効な付与の申請を除く条件を付ける） | SQLite（`the_cleanup_keeps_a_request_whose_approval_is_in_force`）。DB の条件なので証明の範囲外 |
| 承認が有効な間、監査ログの保存期間をその申請の監査ログが付与の終わりより前に消える長さへ縮めて保存しない（値の保存と設定ファイルの値への戻しの両方。長くする保存は常に受け付ける。設定ファイルで縮めた値は対象外） | `ticket_request_policy.rs` の `may_save_audit_retention`。必要な長さは `approval_cancel::audit_retention_needed`（有効な付与のうち、申請から付与の終わりまでの最長）。判定と保存は `warpgate-admin/src/api/operational_settings.rs` の `save` で1つの書き込みトランザクション。保存と承認（`approve_ticket_request`）は、どちらもトランザクションの最初に parameters の行をロックし（`setting_overrides::parameters_for_update`。PostgreSQL・MySQL は `FOR UPDATE`、SQLite は `BEGIN IMMEDIATE`）、コミットまで保持する。そのため、一方はもう一方のコミットを待って、その結果を読む | Kani、SQLite、e2e、SQL 文のロック句（Rust）。PostgreSQL・MySQL での同時実行は論証のみで、実行していない |
| 承認でロールの割り当てに書く期限（縮めない、期限なしにしない） | `ticket_request_policy.rs` の `granted_expiry`。割り当ての行を書き込みトランザクションの中で読む（PostgreSQL・MySQL は `FOR UPDATE`） | Kani、SQLite |
| 期間から期限の時刻への計算（ちょうどその期間か拒否。丸めや飽和をしない、パニックしない） | `warpgate-core/src/ticket_requests.rs` の `grant_end` | Rust（`grant_end_is_total_and_exact`）。`time` クレートの日時は Kani の範囲外 |
| 誰が申請を決定できるか | `warpgate-admin/src/api/ticket_requests_detail.rs`（`TicketRequestsManage` 権限） | e2e。証明の範囲外 |
| 決定できる申請の状態（保留中のみ、1回だけ） | `ticket_requests.rs` の `approve_ticket_request`、`deny_ticket_request`（`status = pending` の条件付き UPDATE） | SQLite、模擬 Slack・模擬 Discord（同時の押下）、e2e。DB の条件なので証明の範囲外 |
| 期限を過ぎた保留中の申請（設定したときだけ。承認せず、自動で却下する） | `ticket_requests.rs` の `expired`、`approve_ticket_request`（書き込みトランザクションの中で最初に確認）、`deny_expired_ticket_requests`（`deny_ticket_request` と同じ条件付き UPDATE） | Rust（`expiry_counts_from_the_filing`）、SQLite（`security_invariant_an_expired_request_cannot_be_approved`、`the_sweep_denies_only_pending_requests_past_the_limit`）。証明の範囲外 |
| ロールの期限と取り消し | SQL の条件（`UserRoleAssignment` の `revoked_at`、`expires_at`） | e2e（`test_role_expiry.py`、`test_role_access_ends_sessions.py`）。証明の範囲外 |
| 管理者による接続ごとの承認（`require_approval`） | `warpgate-core/src/approvals` | SQLite、e2e |
| クライアントが送る監査 ID（`WARPGATE_*`）の無視 | `session.rs` の `_channel_env_request` | e2e |
| ロールの和（任意のコマンド、伏せ字）と、要求の種類ごとの可否 | `warpgate-common/src/role_command_policy.rs` | Kani、Rust |
| 利用者とターゲットから実際の権限を求める DB 照会（失効・期限切れのロールを除く） | `warpgate-core/src/command_access.rs` の `effective_access` | SQLite。証明の範囲外 |
| 登録コマンドの引数の対応、argv の組み立て、コマンド行 | `warpgate-named-ops/src/decision.rs` | Kani、Rust（プロパティテスト） |
| 登録コマンドの要求の書式、引数の型、定義の構文 | `warpgate-named-ops/src/request.rs`、`types.rs`、`command.rs` | Rust（全数・プロパティテスト）。文字列の処理なので Kani の範囲外 |
| SSH の要求ごとの検査（exec・シェル・サブシステム・転送、メニューからの選択、`env`） | `warpgate-protocol-ssh/src/server/session.rs` の `CommandGate`、`gate_decision` | Rust、e2e（`test_registered_commands.py`）。判定の中身は上の 2 つと同じ |
| Web SSH の端末は「任意のコマンド」が要る（セッションの作成時と端末を開くたび） | `warpgate-web-ssh/src/access.rs` の `terminal_refusal`、`manager.rs`、`session.rs` | Rust、e2e（`test_web_ssh.py`）。判定は `admits_request` と同じ |
| 登録コマンドの終了の記録（受け付けたコマンドごとにちょうど 1 つ、終わり方つき） | `warpgate-protocol-ssh/src/server/named_running.rs`、`session.rs` | Rust（シグナル、終了コードなしの終了、セッションの終了）、e2e（記録の数）。証明の範囲外 |
| ログイン試行の制限 | `warpgate-core/src/login_protection` | Rust、e2e |
| 伏せ字ビュー: 値とキーを平文にしてよいか（許可リスト、型、辞書） | `warpgate-redact/src/core/tree.rs` の `combine_scalar`、`combine_key` と `types.rs`、`path.rs` | Kani（組み合わせ、パスの照合、型）、Rust（全数・ランダム）。下の「伏せ字ビュー」を参照 |
| 伏せ字ビュー: 秘密の照合と公開前の最終チェック | `warpgate-redact/src/core/matcher.rs` の `gate`、`decide` | Rust（全数テスト、秘密を埋め込んだランダム文書）。証明の範囲外 |
| シェルコマンドの検出の隔離と停止、`ssh.shell_command_detection` | `warpgate-protocol-ssh/src/channel_audit.rs`（`detect`）、`command_detector.rs` | Rust（失敗の注入）。下の「セッションの中身を読む端末エミュレータ」を参照 |
| 録画のスナップショット用エミュレータの隔離 | `warpgate-core/src/recordings/terminal.rs`（`on_screen`）、`protocols/terminal_screen.rs` | SQLite（失敗の注入） |
| 端末エミュレータに渡すバイト列の制限 | `warpgate-common/src/terminal_input.rs`（`TerminalInputBounds`）。`command_detector.rs` と `terminal_screen.rs` の前に置く | Kani（1 バイトの処理）、Rust（通常の出力が変わらないこと、分割に依らないこと、制限を加えても画面が同じこと、長い乱数の入力で制限が守られること） |
| 登録した値のマスク（SSH の出力、録画、ログで、どのバイトを送り、保留し、何に置き換えるか。置き換える文字は、設定した文字か、なければ名前を大文字にして角かっこで囲んだもの。1 つの名前の値（1〜5 個）はすべて同じ文字。連続した出現がすべて同じ文字を持つときだけその文字、ほかは `[MASKED]`） | `warpgate-common/src/secret_mask.rs` の `Masker` と照合表 `Patterns`。`warpgate-core/src/secret_masking.rs`、`warpgate-protocol-ssh/src/output_mask.rs` から使う | Kani（`Masker`）、Rust（`Patterns` を含む全数テストとプロパティテスト）、e2e（`test_secret_masking.py`） |
| ゲートウェイのコードがプロセスを起動しないこと | `security/no_process_launch.py` | ソース検査と、その規則自体のテスト |
| 録画を平文・暗号化・拒否のどれにするか | `warpgate-common/src/recording_gate.rs` の `decide`。`warpgate-core/src/recordings/encryption.rs` の `Protection::resolve` が、登録した鍵と設定で呼ぶ | Kani（`recording_gate`）、Rust。下の「録画の暗号化」を参照 |
| 暗号化した録画の書き込み（平文をディスクに書かない、セグメントに区切って tar にまとめる、停止時に最後まで書く） | `warpgate-core/src/recordings/writer.rs`、`segments.rs` の `SegmentedArchive`、`encryption.rs` の `EncryptingStream` | SQLite（復号した結果、ディスクと S3 の中身、停止）、Rust（セグメントの区切り、強制終了の後、手順）。証明の範囲外 |
| 録画を始められないときにセッションを拒否する | `warpgate-core/src/recordings/mod.rs` の `refuses_session` と、各プロトコルの録画の開始 | SQLite（コアの拒否）。各プロトコルの拒否の配線はテストなし |
| ゲートウェイのコードが使う age の API | `security/recording_crypto_names.py` | ソース検査と、その規則自体のテスト |
| プログラムのコードがチケットを書き込まないこと | `security/no_ticket_insert.py` | ソース検査と、その規則自体のテスト |
| MFA の認証要素の組み合わせ（TOTP には別の要素も必要、出せる要素がなければ拒否） | `warpgate-common/src/auth/mfa_policy.rs` の `missing_mfa_factors` と `mfa_decision`。`policy.rs` の `MfaEnforcementPolicy` が呼び、`warpgate-core/src/config_providers/db.rs` の `get_credential_policy` が利用者とプロトコルの対応する要素で組み立てる。拒否は `AuthState` で `Rejected` になる | Kani（`mfa_policy`）、Rust（`policy.rs` の全組み合わせのテスト、`AuthState`、DB の設定でのテスト） |
| 利用者ごとに「無効」にした入り口（どの認証情報の組み合わせでも、チケットでも API トークンでも入れない。無効にしていない入り口は今までどおり） | `warpgate-common/src/auth/entry_point_policy.rs` の `gate`。ログインは `policy.rs` の `EntryPointPolicy`（`get_credential_policy` が MFA を含む全体の外側に置く）、チケットは `validate_ticket`、API トークンは `user_for_api_token`（HTTP）と Kubernetes の `authenticate_kubernetes_user` が、`refused_at_entry_point` を通して同じ `gate` を呼ぶ | Kani（`entry_point_policy`）、Rust（`policy.rs` で 6 種類の認証情報の全部分集合 × 全プロトコル × 4 種類のポリシー）、e2e |

## Kani の前提と範囲

Kani は実行時に呼ぶ [チケットの判定](../warpgate-common/src/ticket_policy.rs)、
[SSH の期限遷移](../warpgate-protocol-ssh/src/server/session_deadline.rs)、
[SSH チャネルポリシーの判定](../warpgate-common/src/ssh_channel_policy.rs)、
[MFA の追加要件](../warpgate-common/src/auth/mfa_policy.rs)、
[無効にした入り口の判定](../warpgate-common/src/auth/entry_point_policy.rs)、
[チケット申請の判定](../warpgate-common/src/ticket_request_policy.rs)、
[エージェントの判定](../warpgate-common/src/agent_policy.rs)、
[Slack・Discord で決定できるかの判定](../warpgate-common/src/chat_approval_policy.rs)、
[録画の暗号化の判定](../warpgate-common/src/recording_gate.rs) を、
コピーせずにそのまま読み込みます。各ハーネスの前提は次のとおりです。

| ハーネス | 入力の範囲と前提 |
| --- | --- |
| `ticket_redemption` | 時刻は UTC のナノ秒を `i128`、残回数は `i16`、寿命の上限は `u128` の全値。時計の正しさとロックは範囲外 |
| `ssh_session_deadline` | 単調時計の時刻を `u64` の全値で表す。比較だけを使うので、実行時の Tokio の単調時計と順序が同じであることを前提にする |
| `ssh_channel_policy` | 11 個のスイッチの全組み合わせと全種類。メニューの再確認は要求 2 件まで。要求から種類への対応は範囲外 |
| `mfa_policy` | 検証済みかどうかと、出せる要素があるかどうかの真偽値の全組み合わせ。認証要素の集合から真偽値への変換（`MfaEnforcementPolicy`）は範囲外で、Rust のテストで 5 種類の要素の全部分集合を確かめる |
| `ticket_requests` | 真偽値の全組み合わせ、期間と上限は `Option<i64>` の全値、監査ログの保存期間（保存する値と設定中の値）と承認時の残り時間は `i64` の全値、必要な保存期間は `Option<i64>` の全値、既存の割り当ては 3 種類（なし・期限なし・期限付きで期限は `i64` の全値）。ロールを持つか、条件のロールを持つか、申請できるロールかは呼び出し側の DB 照会の結果を前提にする。期間から期限の時刻を計算する部分（`grant_end`）は範囲外で、Rust のテストで扱う（上の表） |
| `chat_approval` | 真偽値の全組み合わせ、申請時間は `Option<u32>`（DB の `i64` からの変換は表せない値を拒否する関数ごと検証）の全値。紐づけと権限の有無は呼び出し側の DB 照会の結果を前提にする |
| `chat_login_approval` | 真偽値の全組み合わせ。紐づけと権限の有無、残りがブラウザー承認だけか、エージェントかは呼び出し側の DB 照会の結果を前提にする。専用のジョブ（`KANI_SUITE=login`）で 1 本ずつ実行し、最悪の合計はハーネス 4 本 + 変異 6 件で 50 分（ジョブの上限は 60 分） |
| `agent_policy` | 時刻は UTC 秒の `i64`（使用判定はナノ秒の `i128`）、上限は `u64` の全値。報告は題名と本文を測った結果（真偽値と `usize`、件数は `u64`）の全値で、文字列の測り方（`measure_report`）は Rust のテストで扱う |
| `sftp_audit` | 判定の関数は引数（`u32`・`usize`・真偽値）のすべての値。文字列の読み取りは 8 バイトまでの入力。詳しくは下の「SFTP 監査のパーサ」の表のとおり。専用のジョブ（`KANI_SUITE=sftp`）で、ハーネス 1 本ごとに実行する |
| `terminal_input` | フィルタの状態はすべての種類、数（引数の値と本体の長さ）は上限以内の `u16` の全値、入力は任意の 1 バイト。1 ステップだけを検証し、ループは数を 10 進で書き出す 4 回だけ。専用のジョブ（`KANI_SUITE=terminal`）で 1 本ずつ実行し、最悪の合計はハーネス 4 本 + 変異 5 件で 45 分（ジョブの上限は 60 分） |
| `registered_commands` | ロールは 3 個までの真偽値の全組み合わせ。引数の対応は宣言 3 個まで・指定 4 個までの `u8` の名前（宣言の名前は互いに異なる前提）。argv の引数番号は 0〜2（2 以上はどれも範囲外として同じに振る舞う）。argv は要素 3 個、各値 2 バイト、接頭辞 1 バイトまで。コマンド行は 2 バイトの要素 2 個（中身は任意のバイト）で、行が `'e1' 'e2'` の形にちょうどなることを確かめる。長さを任意にすると 5 分の上限を超えたため形は固定し、空の要素は別のハーネスで扱う。文字の判定は 256 通りすべて。文字列の解析と型の検査は範囲外（Rust のテストで確認）。シェルが単一引用符の中身をそのまま読むことは前提。専用のジョブ（`KANI_SUITE=commands`）で 1 本ずつ実行し、最悪の合計はハーネス 7 本 + 変異 15 件で 110 分（ジョブの上限は 115 分） |
| `entry_point_policy` | 7 つの入り口それぞれを無効にするかどうかの全組み合わせ（128 通り）、全部の入り口、奥のポリシーの 3 種類の答え（通す・追加を求める・拒否）。奥のポリシーの答えは任意なので、認証情報・MFA・アカウントのポリシーがどうであっても成り立つ。設定の文字列から入り口への対応は範囲外で、Rust のテストで 7 つすべてを確かめる。専用のジョブ（`KANI_SUITE=entry`）で 1 本ずつ実行し、最悪の合計はハーネス 2 本 + 変異 5 件で 35 分（ジョブの上限は 50 分） |
| `secret_mask` | `secret_mask.rs` の `Masker` の `push`・`feed`・`release`・`end_run`・`finish` と `join` をそのまま使う。証明する性質は、出現の中のバイトを 1 バイトも出さないこと、外のバイトを変えずに順番どおり出すこと、連続（run）ごとに置き換えを 1 回だけ、run が終わった位置に出すこと、その置き換えが「run の中の出現がすべて同じ置き換える文字を持つならその文字、違う文字が混ざれば `[MASKED]`」であること（どの値がどの文字を持つか、つまり設定した文字か名前から作った文字かは照合器の外で決まり、Rust のテストで確かめる）。照合表は固定した値から素朴に作った表（「値の先頭になる最長の末尾」と「そこで終わる値の置き換える文字」）をコードに書いた定数、保留は 4 枠の固定長の配列、出力は 1 バイトか置き換えを 1 つずつ表す固定長の配列に置き換える。値は 2 文字で 3 バイトまでの 2 個を 3 組（`aba`+`b`、`aab`+`ba`、`abb`+`ba`）に固定し、各値の置き換える文字はマーカーか 2 種類の文字のすべての組み合わせ、入力は 3 文字の 4 バイトの全値を 1 バイトずつ流す（登録があるとき `push` は区切りに関係なく 1 バイトずつ処理する。分割は Rust のテストで確かめる）。Warpgate で使う照合表 `Patterns`（`Vec` と失敗リンク、置き換える文字の表）、`VecDeque`・`Vec`、登録が変わったときの `rebase` は範囲外で、Rust の全数テスト（値 1〜2 個・置き換える文字がマーカー／同じ／違う・5 バイトまでの全入力・2 つに分けるすべての位置）、プロパティテスト、`rebase` のテストで確かめる。専用のジョブ（`KANI_SUITE=mask`）で 1 本ずつ実行し、最悪の合計はハーネス 3 本 + 変異 7 件で 50 分（ジョブの上限は 60 分） |
| `recording_gate` | 暗号化の設定（真偽値）、0〜4 個の鍵（上限 2 個を 2 つ超えるまで）、各鍵が有効かどうかの全組み合わせ。鍵の文字列が age の公開鍵として正しいかどうか（`valid`）は任意の答えとして扱い、判定はその答えに対して成り立つ。鍵の解析そのもの、録画の書き込み、各プロトコルの拒否は範囲外（Rust のテスト、下の「録画の暗号化」）。専用のジョブ（`KANI_SUITE=recording`）で 1 本ずつ実行し、最悪の合計はハーネス 2 本 + 変異 5 件で 35 分（ジョブの上限は 50 分） |

上の `sftp_audit` 以外の既定のジョブの 7 つのハーネスはループの展開が最大 16 回（`--default-unwind 16`）で足ります。
伏せ字ビューのハーネスは、それぞれ自分の展開回数を指定します（指定のないループの既定は 8 回）。
`check.sh` は、その 7 つは検証ファイルごとに、伏せ字ビューはハーネス 1 本ごとに実行します。
どの実行にも 5 分（伏せ字ビューの `version_alphabet_and_length` だけ 10 分）の制限時間と、
10 GiB のアドレス空間の上限を付けます（GitHub のランナーは 16 GB）。時間切れ、メモリ上限での停止、
満たされない cover、到達できない cover は、どれもその実行の失敗として扱い、ログにその旨を表示します。
最悪の場合の合計（7 ファイル + 変異 39 件 + 伏せ字ビュー 11 本で各 5 分、1 本 10 分 = 295 分）より、
ジョブの上限（360 分。GitHub のジョブの上限）を長くしています。証明を通すためにこれらの上限を引き上げることはしません。Kani は大量のメモリを使うことがあるため、
GitHub Actions（Linux x86-64）でだけ実行し、開発用のマシンでは実行しません。

SQLite テストは、その判定を行ロック下で使う処理と申請のトランザクションを
確認します。DB エンジン、暗号実装、SSH の通信処理全体は証明の範囲外です（SFTP 監査のパーサは例外。下の「SFTP 監査のパーサ」を参照）。
分散構成の期限判定は、各 Warpgate ノードの UTC 時刻に依存します。

### 空の証明にしないための確認

- 各ハーネスには `kani::cover!` で「その場面が実際に起こりうる」ことを確認する
  条件を入れています。満たせない cover があると `check.sh` は失敗します。
- `security/kani/mutations.tsv` の各行は、判定を1行だけ壊す変更です。`check.sh`
  は作業用のコピーにだけ変更を当て、対応するハーネスの検証が失敗することを
  確認します。失敗しない（壊しても証明が通る）場合や、変更後のコードが
  コンパイルできない場合は CI を失敗させます。壊した版はリポジトリには入れません。

不変条件を満たさない場合、Kani は失敗した条件と、反例を実行し直すための
Rust テストを CI ログに表示します。すべての検証ファイルを実行し、どれかが失敗したら
CI のジョブも失敗します。

CI と同じチェックは次のコマンドです（Linux x86-64 の CI 用。Kani は大量のメモリを使うため、開発用のマシンでは実行しないこと）。

```sh
bash security/kani/check.sh
cargo test --locked -p warpgate-common -p warpgate-core --features warpgate-core/sqlite --lib security_invariant
```

## SFTP 監査のパーサ

SFTP の監査（[`sftp_audit.rs`](../warpgate-protocol-ssh/src/sftp_audit.rs)）は、
クライアントとターゲットが送るバイト列からパケットを切り出し、要求と応答を対応させて
監査イベントにします。このバイト列は敵対的でありえます。解析は
[`sftp_parser.rs`](../warpgate-protocol-ssh/src/sftp_parser.rs) に、長さ・上限・表の大きさについての
判定はすべて [`sftp_rules.rs`](../warpgate-protocol-ssh/src/sftp_rules.rs) の小さな関数にあり、
どちらも `std` だけを使います。Kani のハーネス（[`sftp_audit.rs`](kani/sftp_audit.rs)）は
この 2 つのファイルをコピーせずに読み込みます。解析側は長さや個数の計算を自分では行わず、
必ずこれらの関数を呼びます。

パーサがエラーを返すと、`channel_audit.rs` の `observe_sftp` はパーサを捨て、
そのチャネルでは以後解析しません。通信の転送はパーサの結果に関係なく続きます。

**Kani で証明すること**（判定の関数は引数のすべての値で。入力の長さの上限はありません）

| ハーネス | 対象 | 範囲 | 証明する性質 |
| --- | --- | --- | --- |
| `packet_lengths_are_accepted_exactly_within_the_limit` | `frame_length` | 宣言された長さは `u32`、上限は `usize` のすべての値 | 1 以上・上限以下のときだけ受け入れ、フレーム長は長さ欄 4 バイトとの和でオーバーフローしない |
| `filling_takes_only_what_the_frame_still_needs` | `bytes_to_take` | 3 つの `usize` のすべての値 | 取り込むバイト数は手元の入力とフレームの残りを超えず、取れるだけ取る。保持がフレームより長ければ拒否 |
| `string_sizes_are_accepted_exactly_within_the_limit_and_the_data` | `string_size` | 宣言された長さは `u32`、残りと上限は `usize` のすべての値 | 上限以内でデータが揃っているときだけ受け入れ、取り出す範囲は残りのデータの中にある |
| `data_lengths_are_reported_without_truncation` | `data_length` | `usize` のすべての値 | 報告する長さを切り詰めない。パケットに入る長さ（`MAX_PACKET_SIZE` 以下）は必ず表せる |
| `the_pending_table_never_passes_its_limit` | `admit_request` | 件数と上限は `usize`、重複は真偽値のすべての値 | 空きがあり、同じ id が待っていないときだけ受け入れ、受け入れた後も上限以内 |
| `the_handle_table_never_passes_its_limit` | `admit_handle` | 件数と上限は `usize` のすべての値 | 空きがあるときだけ受け入れ、受け入れた後も上限以内（既にあるハンドルの置き換えも、表が一杯なら拒否） |
| `an_error_stops_the_parser_for_good` | `Gate::run`（`Session::observe` はすべての呼び出しをこれに通す） | 中の処理の結果を毎回任意に選ぶ 5 回の呼び出し | 最初のエラーまでは中の処理を実行してその結果を返し、以後は中の処理を実行せず常に停止のエラーを返す |
| `strings_stay_within_their_limit` | `string` | 任意の 8 バイトまでの入力、上限は `usize` の任意の値 | 上限以内で全体が揃った文字列だけを読み、範囲外アクセスがない |

各ハーネスには `kani::cover!`（上限ちょうど、上限を 1 つ超える、空のパケット、表が一杯になる、
実際の上限値など）があり、`mutations.tsv` の SFTP の 12 行（比較の `>=` を `>` にする、
検査を 1 つ外す、停止のフラグの確認や設定を外す、など）はそれぞれ対応するハーネスを失敗させます。
どのハーネスも上限（1 本・変異 1 件ごとに 5 分と 10 GiB）に収まるように作っています。判定の関数の
証明はループもヒープも使わず、停止の証明は真偽値だけの 5 回のループ、文字列の証明は固定長の配列だけを
使います。専用のジョブの最悪の合計は 8 本 + 変異 12 件で 100 分です（ジョブの上限は 115 分）。

**clippy で禁止すること**: `sftp_parser.rs` と `sftp_rules.rs` は、モジュール単位で
`clippy::indexing_slicing`、`clippy::arithmetic_side_effects`、`clippy::as_conversions`、
`clippy::unwrap_used`、`clippy::expect_used`、`clippy::panic`、`clippy::unreachable`、
`clippy::todo`、`clippy::unimplemented` を禁止しています。バイトは `get`、`split_at_checked`、
`split_first_chunk` などの検査付きの方法でだけ読みます。CI の `Clippy`（`just clippy`、
`cargo cranky --workspace --all-features`）がこの禁止を確かめます（テスト用のコードは対象外）。
メモリ確保の失敗と、標準ライブラリの `Vec::insert`・`Vec::remove`（位置は直前の二分探索の結果）の
中での失敗は、この禁止の範囲外です。

**Rust のテストだけで確かめること**: パケットの区切り（`Frames::feed`）、要求と応答の解析
（種類ごとの項目の読み取り）、保留中の要求の表とハンドルの表の操作（並び順、置き換え、削除）、
解析側が判定の関数を正しい引数で呼んでいること。これらをバイト列の上で Kani にかけると、
6〜14 バイトの入力でも 5 分か 10 GiB の上限に達したため（`Vec` の上の操作が原因と見ています）、
証明には含めていません。代わりに次のテストがあります。

- 名前付きのテスト（[`sftp_audit_limit_tests.rs`](../warpgate-protocol-ssh/src/sftp_audit_limit_tests.rs)）:
  保留中の要求 1024 件と 1 件超え、同じ id の 2 回目、ハンドル 1024 件と 1 件超え、
  パス 4096 バイトと 1 バイト超え、ハンドル 256 バイトと 1 バイト超え（両方向）、
  パケット 512 KiB と 1 バイト超え、読み取り・書き込み・名前の変更（拡張を含む）で記録する
  パス・位置・長さ・転送量、閉じたハンドルの忘却、エラー後に両方向の呼び出しを拒否し何も報告しないこと。
- ランダムテスト（[`sftp_audit_random_tests.rs`](../warpgate-protocol-ssh/src/sftp_audit_random_tests.rs)）:
  1 ケースあたり 2500〜5000 組の要求と応答（`MIN_OPS` 以上。表の上限 1024 を何度も越える長さ）を
  ランダムな位置で区切って流し、毎回の区切りで、変更前の実装（テスト専用のコピー）と同じイベントを
  同じ順に報告し、同じ区切りで同じエラーになることを確かめます。正常なセッション、上限を 1 つ超える
  セッション、壊したセッション（バイトの反転、切り詰め、誤った長さ、ゴミ、重複した id、
  要求のない応答、長すぎる長さ）の 3 本で、各 30 ケース（`SFTP_FUZZ_CASES`、種は固定で
  `SFTP_FUZZ_SEED` で変更可）。どれも解析したパケット数と報告したイベント数の下限を確かめ、
  途中で止まった実行は失敗にします。
- `ChannelAudit` のテスト（[`channel_audit_sftp_tests.rs`](../warpgate-protocol-ssh/src/channel_audit_sftp_tests.rs)）:
  拒否されたストリームではパーサを捨てて通信は続け、同じチャネルで解析を再開しないこと。

解析側が判定の関数を呼ぶ箇所は Kani の対象外なので、そこを 1 行ずつ壊した 8 通り（判定の関数に渡す
引数を変える、バッファを空にしない、ハンドルの上限検査を外す、停止のフラグの確認や設定を外す、など）で
上のテストが失敗することを、この変更の作成時に手元で確かめました（CI では実行しません）。
バッファを空にしない変更は解析を無限ループさせるため、120 秒の制限（変更しない場合のテストは約 3 秒）で
止まったことを検出とみなしました。

**範囲外**: 監査イベントの書き出し（`tracing`）、パスの表示用の文字列への変換、
SSH の通信処理そのもの。

## 伏せ字ビュー（warpgate-redact）

[warpgate-redact](../docs/redact.md) は、設定ファイルなどを許可リストに沿って伏せ字にし、
読み取り専用アカウント向けのディレクトリへ公開します。判定の中核
（[`warpgate-redact/src/core`](../warpgate-redact/src/core)）は `std` だけを使います。
文字列を走査する部分は Kani では CI の時間内に終わらなかったため、**判定の組み合わせだけを Kani で
証明し、文字列の扱いは有界の全数テストとランダムテストで確かめます**。どの性質をどの方法で
確かめているかは次のとおりです。

| 性質 | 内容 | 確認方法 |
| --- | --- | --- |
| 1 | 最終チェックを通ったバイト列には、辞書の値も、決められた変形（ASCII の大文字小文字、`.` `-` `_` の有無、ドット区切りの逆順）をした値も含まれず、最終チェックを通らないものは公開されない | **テスト**: `a A b . - _` からなる 6 バイトまでの全文字列 × 3 バイトまでの全辞書項目で、走査・照合・最終チェックを素直に書いた仕様と比較（全数）。印字できないバイトは 256 通りすべてを確認。公開の判断は単体テスト。全工程は `planted_secrets` |
| 2 | 平文で出る値とキーは、辞書の値を含まず、平文にできる文字だけからなり、規則が許可し型が受け入れたものだけで、それ以外はすべて正しい種類のトークンになる | **Kani**（`redact_tree`）: 判定の組み合わせ（辞書の一致・文字の適否・規則ごとのパス一致／型の有無／型の受け入れ）を規則 4 つまでのすべての組み合わせで証明。**テスト**: 木をたどる処理が各要素をその要素自身のパスで判定し、結果どおりに出力することは、ランダムな木と規則 6 万組で確認 |
| 3 | パスの照合は、規則が対象とするパスにしか一致しない（長さの違うパスや、前方だけの一致で一致しない） | **Kani**（`redact_path`）: 1 段ごとの一致を任意の表に置き換え、4 段までのすべてのパターンとパスで「同じ長さで全段が一致するときだけ一致」「キーを平文にできるのは、親のパスに一致する前方部分の次の段が名前を挙げたときだけ」を証明。**テスト**: 1 段の一致（リテラル・`*`・型付きキー・`[]` とキー・列要素の全組み合わせ）は単体テスト |
| 4 | 組み込みの各型は、その型の文字種と長さに収まる文字列しか受け入れない | **Kani**（`redact_types`）: 任意のバイトからなる文字列で、`bool` `int` `port` `identifier` `duration` は 7 バイトまで、`version` `enum` は 4 バイトまで。**テスト**: コンテナイメージ参照（`image`）とポート対応（`port_mapping`）は、Kani では CI で完了しなかったため（`image` は 5 バイトでも約 2 分でランナーごと停止、`port_mapping` は 4 バイトで 10 GiB のメモリ上限に到達）、短い文字列の全数テストとランダムテストで確認。`image` は `a 1 / : @ . - _ A` からなる 6 バイトまでの全文字列（レジストリの設定 3 通り）と 30 万件、`port_mapping` は `0 1 9 : / - t c p u d s x .` からなる 6 バイトまでの全文字列と 30 万件。上限の長さ（32、64、128、255 バイト）も単体テスト |

証明の外にあるもの（テストで確認）: 文字列の照合と最終チェック、木をたどる処理、写像の並べ替え、
YAML・JSON・TOML のパーサ（`saphyr-parser`、`serde_json`、`toml_edit`）と env 形式の読み取り、
出力の整形、ファイルシステムの操作、鍵付き MAC（HMAC-SHA-256）、コマンドの実行、
読み取りアカウントでの自己検査。`planted_secrets` は、4 つの形式の文書に値・キー・コメント・
アンカー名・エスケープ・許可リストの中へ秘密を埋め込んで全工程を通し、公開されたどのバイト列にも
秘密が（上の変形でも）現れないことを確かめます（CI では各形式 2000 件）。

空証明と弱い確認を防ぐため、次の仕組みを入れています。

- 各ハーネスに `kani::cover!` を置き、`check.sh` は満たされない cover が一つでもあれば失敗にします。
- `check.sh` は伏せ字ビューのハーネスを 1 本ずつ実行し、時間とメモリの上限（上の「Kani の前提と範囲」を参照）を超えた場合はそのハーネスの失敗として扱います。
- `Redaction proof mutants` ワークフローは、[`redact_mutants.py`](kani/redact_mutants.py) の 22 種類の 1 行の壊し方をひとつずつ適用し、対応する Kani ハーネスまたはテストが失敗することを確かめます。

Kani は大量のメモリを使うことがあるため、CI（GitHub Actions）でのみ実行してください。

## セッションの中身を読む端末エミュレータ

SSH の通信は利用者や接続先が送るバイト列で、敵対的でありえます。ゲートウェイの中では、
次の 2 か所でこのバイト列を第三者の端末エミュレータ（`vt100` クレート）に通します。

- シェルコマンドの検出（[`command_detector.rs`](../warpgate-protocol-ssh/src/command_detector.rs)）。
  PTY のあるチャネルで、SSH と Web SSH の両方。`ssh.shell_command_detection`（既定は無効）で有効にでき、
  無効のときはエミュレータを作りません。
- 録画のスナップショット（[`terminal_screen.rs`](../warpgate-core/src/protocols/terminal_screen.rs)）。
  端末の録画（SSH、Web SSH、Kubernetes）で、録画の出力をすべて通します。上の設定とは関係なく動きます。

エミュレータの呼び出しは、どちらも 1 回ずつ `catch_unwind` で囲んでいます。中でパニックが起きたら、
そのエミュレータを捨て、監査イベントを 1 つ出し、そのチャネル（録画）では二度と使いません。
コマンドの検出は `SshShellCommandAuditGap1`、録画は `TerminalRecordingSnapshotGap1` です
（[`docs/ssh-audit.md`](../docs/ssh-audit.md)）。録画への書き込みはエミュレータより先に行うので、
エミュレータが失敗しても録画のバイト列は欠けません。この隔離はリリースビルドがパニックを巻き戻す
（`panic = "abort"` にしない）ことを前提にしています。

どちらのエミュレータにも、セッションの中身をそのまま渡さず、`TerminalInputBounds`
（[`terminal_input.rs`](../warpgate-common/src/terminal_input.rs)）を通してから渡します。私的な印のない
制御シーケンス（CSI）の数値の引数は画面の最大の大きさ（1024）で頭打ちにし、文字列シーケンス
（OSC、DCS、SOS、PM、APC）の本体は 1024 バイトまで渡して残りを捨てます。どちらもエミュレータが画面に描く
結果を変えません。録画そのものには何も手を加えません。1 バイトずつの処理は Kani で証明します（専用のジョブ、`KANI_SUITE=terminal`）。

第三者のエミュレータ全体を Kani で証明するのは現実的ではありません（対象のコードと状態が大きいため）。代わりに、テスト用の仕掛けでエミュレータの中に失敗を起こし、隔離の働きを確かめます。

- 入力・出力・リサイズのそれぞれで検出の中にパニックを起こし、呼び出しがすべて成功すること（通信は続く）、
  実際の録画にすべてのバイトとリサイズが残ること、監査イベントが 1 つだけ出ること、検出が再開しないことを確かめる。
- 同じチャネルの SFTP の監査と、他のチャネルの検出が続くことを確かめる。
- 設定で止めたとき、エミュレータが作られないことを確かめる。
- 録画側は、出力とリサイズの処理中に失敗を起こし、SQLite とローカルの保存先で、すべてのデータ項目とリサイズが
  残ること、監査イベントが 1 つだけ出ること、以後のスナップショットがないことを確かめる。

## プロセスを起動しない

ゲートウェイのコードはプロセスを起動しません。[`no_process_launch.py`](no_process_launch.py) は
リポジトリ直下のすべてのクレート（新しく追加したものも含む）の Rust ソースを読み、次のものがあれば失敗します。

- `std` と `tokio` の `process` モジュールの、`exit`・`abort`・`id`・`ExitCode` 以外の要素
  （`Command`、`Child` など。`use std::process as p` や `use std::{process}` のような別名やまとめた import も含む）
- `CommandExt`、`pre_exec`、Windows のプロセス API
- `libc`・`nix`・`rustix` 経由の `fork`・`exec*`・`posix_spawn*`・`system`・`popen`・`clone`、
  および `extern` ブロックでのそれらの宣言
- プロセスを起動するためのクレートへの依存、`process` か `full` を有効にした `tokio`、`process` を有効にした `nix`

除外するもの:

| 除外 | 理由 |
| --- | --- |
| `warpgate-agent` | エージェント用のコマンドラインツール。利用者の手元で `ssh` を起動する別のプログラム |
| `warpgate-redact` | 伏せ字ビューのツール。設定したコマンドを実行する別のプログラム |
| ビルドスクリプト（`build.rs`） | ビルド時にだけ動く |
| テスト（`tests/`・`benches/`・`examples/`、`#[cfg(test)]` と `#[cfg(all(test, ...))]` の要素とモジュール） | テストでだけ動く |
| `vendor/` | 第三者のコード |

clippy の `disallowed_methods` ではなくソースを読む検査にしたのは、clippy では除外するクレートで
既存の規則（SQLite のトランザクション）ごと無効にすることになること、CI のターゲットと機能で
コンパイルされるコードしか見ないこと、`libc` などに依存しないクレートでは対象のパスを解決できない
ことのためです。ソースの文字列を読むので、他のクレートのマクロが生成するコードや、依存クレートの
内部で起動されるプロセスは対象外です。規則自体のテスト（[`test_no_process_launch.py`](test_no_process_launch.py)）は、
各起動方法が検出されること、無害な使い方・コメント・文字列・テストのコード・除外した場所が
検出されないことを確かめます。

```sh
python3 -m unittest discover -s security -p 'test_no_process_launch.py'
python3 security/no_process_launch.py
```

## 録画の暗号化

録画の暗号化（[`docs/recording-encryption.md`](../docs/recording-encryption.md)）のうち、Kani で証明するのは、
録画を平文・暗号化・拒否のどれにするかの判定（[`recording_gate.rs`](../warpgate-common/src/recording_gate.rs) の `decide`）だけです。
専用のジョブ（`KANI_SUITE=recording`）で、設定の有無、4 個までの鍵の数、各鍵が有効かどうかのすべての組み合わせについて、
次のことを証明します。判定を 1 行ずつ壊した変異は、どれも証明で検出されます。

- 暗号化を有効にしていれば、平文にはならない。
- 暗号化するのは、鍵が 1〜2 個で、すべて有効なときだけ。それ以外は理由（鍵がない、多すぎる、無効な鍵がある）つきで拒否する。
- 無効な鍵が 1 つあれば、どの位置にあっても拒否する。
- 暗号化を無効にしていれば、従来どおり平文。

ほかはすべてテストだけで確かめます（証明の範囲外）。

- 書き込み（[`writer.rs`](../warpgate-core/src/recordings/writer.rs)、[`segments.rs`](../warpgate-core/src/recordings/segments.rs)、[`encryption.rs`](../warpgate-core/src/recordings/encryption.rs)）: SQLite のテストで、
  ローカルと S3（模擬）の両方について、各ファイル（age のセグメントの tar）が登録したどちらの鍵でも書いた内容そのものに復号できること、
  セッション中と終了後のディスクのファイルと S3 に送ったパートに、書いた内容の 16 バイトの並びが 1 つも現れないこと、
  端末の録画で入力した文字がディスクに現れないこと、鍵がなければ録画の行もファイルも作らないこと、
  保存先に書けなければ録画を始めないこと、サービスの停止（SIGTERM と同じ経路）ですべてのファイルを最後まで書くこと、
  鍵の変更が後で始まる録画から効くこと、ライブ表示がディスクを読まずにメモリから送ることを確かめます。
  検査の仕組みそのものが平文を見つけられることも、暗号化しない録画で確かめます。
- セグメント: 復号したセグメントを順につなぐと書いた内容と 1 バイトも違わないこと、セグメントを閉じるのが書き込みの区切りであること、
  最初の書き込みから 1 分たったときと 1 MiB に達したときに閉じること、tar の項目の名前が 8 桁の番号の順であることを確かめます。
- 途中で止まったファイル: 強制終了で残る形（閉じたセグメントだけで tar の終わりがないもの、最後の項目が途中で切れたもの）でも、
  閉じたセグメントはすべて読め、失うのは開いていたセグメントだけであることを確かめます。
- 公開した見本（`tests/recording-encryption-sample`）: 見本の鍵で復号してつないだ結果が `data.ndjson` と一致すること、
  途中で切れた見本が閉じたセグメントの分（先頭 162521 バイト）を返すこと、ほかの鍵では読めないことを確かめます。
  文書の手順（`tar -xf` で展開し、名前の順に復号してつなぐ）も、システムの `tar` で展開し、`age` コマンドの代わりに
  クレートで復号して確かめます。
- `age` コマンドでの復号: CI（`recording-sample-age.yml`）が、ランナーの OS のパッケージから入れた `age` コマンドで、
  文書と Web UI のドキュメントのページに書いた復号のコマンドをそのまま見本に実行し、上と同じ結果になることを確かめます
  （[`tests/recording-sample-age.sh`](../tests/recording-sample-age.sh)）。
- 公開鍵の受け付け: 正規形の X25519 の `age1…` だけを受け付け、耐量子の鍵、タグの鍵、SSH の鍵、秘密鍵、形を変えたものを拒否することを確かめます。
- 各プロトコルで、録画を始められないときにセッションを拒否する配線（SSH、Web SSH、RDP、VNC、Web デスクトップ、Kubernetes）にはテストがありません。
- 暗号そのもの（age の形式と鍵の扱い）は `age` クレート 0.13.0 に任せ、このリポジトリでは検証しません。

ゲートウェイが age クレートのほかの機能（パスフレーズ、X25519 の秘密鍵、SSH の鍵、プラグイン、復号）を使わないことは、
[`recording_crypto_names.py`](recording_crypto_names.py) で確かめます。テスト以外のコードで、age クレートの名前を通して書いた
要素が、許した 7 つ（`Encryptor`、`Encryptor::with_recipients`、`EncryptError`、`Recipient`、`x25519::Recipient`、
`x25519::Recipient::from_str`、`stream::StreamWriter`）以外なら失敗します。モジュールの import、`*` の import、
別名の import、`with_user_passphrase`、`legacy`(X25519 の受け手を使えるようにする機能)以外の機能を有効にした依存、正確な版に固定していない依存も失敗にします。
テストとの区別は `no_process_launch.py` と同じです。

```sh
python3 -m unittest discover -s security -p 'test_recording_crypto_names.py'
python3 security/recording_crypto_names.py
```

オフラインで録画を読むツール（`warpgate-recording-tool`）は、録画の中身を手元の端末に制御として送らないことを
Rust のテストで確かめます（制御シーケンスを取り除くこと、制御文字と見えない書式文字を印にすること、
画面の文字だけを描くこと、入力の形を厳しく確かめること）。端末エミュレータの前には、ゲートウェイと同じ
`TerminalInputBounds` を置きます。

## チケットを書き込まない

ターゲットへのチケットはもう発行しません。期限付きのアクセスは、期限まで付与するロールです。
管理 API の作成（`POST /tickets`）はどの管理者にも 403 を返して `TicketCreationRefused1` を残し、
行を書き込むコードはありません。[`no_ticket_insert.py`](no_ticket_insert.py) は
リポジトリ直下のすべてのクレート（`vendor/` を除く）の Rust ソースを読み、次のものがあれば失敗します。

- `Ticket::ActiveModel`（まとめた import の `Ticket::{ActiveModel, ...}` も含む）
- `Ticket::Entity::insert`・`insert_many`、`into_table(...Ticket...)`
- チケットのモジュールの glob import（`Ticket::*`）と別名（`Ticket as T`）。上の 2 つを隠せるため
- `tickets` 表への挿入の SQL（文字列の `INSERT INTO tickets`、`into_table("tickets")`）

テストのコード（`tests/`・`benches/`・`examples/`、ビルドスクリプト、`#[cfg(test)]` の要素とモジュール）は
対象外です。テストは、以前の版で作ったチケットが今どう動くかを確かめるために行を書き込みます
（e2e は `tests/util.py` の `seed_ticket` で SQLite に直接書きます）。`warpgate copy-database` は
すべての表の既存の行を別の DB に写す汎用の関数で、表の名前を書かないので検出されず、新しい
付与も作りません。既存のチケットの読み出し、使用、削除はこれまでどおりです。

```sh
python3 -m unittest discover -s security -p 'test_no_ticket_insert.py'
python3 security/no_ticket_insert.py
```
