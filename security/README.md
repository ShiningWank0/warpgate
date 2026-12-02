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
| Kani | ロール保持者限定のターゲットは、ロールのないユーザーには申請対象にならない。ロール保持者は常に申請できる |
| Kani | 自動承認されるのは、ロールを持ち、承認必須でなく、恒久でない申請だけ |
| Kani | 有効化できるのは申請者本人の、承認済みで一時アクセスの申請だけで、有効化は1回まで |
| Kani | 発行されるチケットの有効期間は、有効化の時点の上限を超えない。恒久の申請を一時として承認した場合は5分も超えない |
| Kani | 名前付きの操作: 変更の操作は名前で許可されたときだけ実行でき、読み取りの許可では動かない |
| Kani | 名前付きの操作: 宣言した引数はちょうど 1 回ずつ与えられ、重複・不足・未知の引数は拒否される |
| Kani | 名前付きの操作: カタログの各要素は argv のちょうど 1 要素になり、引数の値はその要素の中にだけ入る（固定長の小さな配列で検証） |
| Kani | 名前付きの操作を設定したターゲットで操作を実行するのは、チャネルポリシーが exec だけを許すときに限る（「exec のみ」の判定は exec 以外をすべて拒否するポリシーと一致する） |
| SQLite | 事前検証後に有効期限や残回数が変わっても、消費時の状態を使う |
| SQLite | 並行した消費の成功は1回。申請の本人、承認済み、一時アクセスという条件を満たす場合に限って有効化でき、同時に有効化しても発行されるチケットは1枚 |
| SQLite | 実際の DB 経由で発行したチケットも、5分の上限と、承認後に下げた上限に従う |
| 変異テスト | 判定を1行だけ壊した版（`security/kani/mutations.tsv`）では、対応する Kani の検証が必ず失敗する |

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
    P["チケット申請・承認・有効化"] --> Q{"申請の判定"}
    Q -. 同じソースを読み込む .-> F
    Q --> B
```

## セキュリティ判定の一覧

フォークが行う、または依存するセキュリティ上の判定と、その確認方法です。
「Kani」は全入力についての証明、「SQLite」は実際の DB を使う Rust テスト、
「Rust」は単体テスト、「e2e」は `tests/` の結合テスト（CI の `Test`）です。

| 判定 | 判定する場所 | 確認方法 |
| --- | --- | --- |
| チケットの使用（期限、残回数、1回の消費） | `warpgate-common/src/ticket_policy.rs` の `decide_redemption` を行ロック下で呼ぶ | Kani、SQLite、e2e |
| 短期専用モード（有限期限、残り1回、上限以内の寿命） | 同上（`max_ttl`） | Kani、SQLite、e2e |
| 短期専用モードで Web SSH を無効化 | `warpgate-web-ssh/src/manager.rs` | なし（テストなし） |
| SSH の開通期限と利用中の期限 | `warpgate-protocol-ssh/src/server/session_deadline.rs` | Kani、e2e |
| 期限切れの強制切断 | `warpgate-protocol-ssh/src/server/session.rs`（`close_at_deadline`） | e2e。証明の範囲外 |
| SSH チャネルポリシー（種類ごとの許可） | `warpgate-common/src/ssh_channel_policy.rs` | Kani、Rust |
| 要求とチャネルの種類の対応、拒否応答 | `warpgate-protocol-ssh/src/server/russh_handler.rs`（`policy_kind`、`refuse`） | Rust、e2e。証明の範囲外 |
| メニュー経由の要求の再確認 | `warpgate-protocol-ssh/src/server/channel_policy.rs` と `ssh_channel_policy.rs` の `first_refused` | Kani（`first_refused`）、Rust、e2e |
| チケットを申請できるか（`may_request_ticket_for`） | `warpgate-common/src/ticket_request_policy.rs`。申請時と申請対象一覧で使う | Kani、Rust、SQLite、e2e |
| `ticket_requests_disabled` | `warpgate-core/src/ticket_requests.rs`、`ticket_request_targets.rs` | e2e |
| 自動承認の条件 | `ticket_request_policy.rs` の `auto_approves` | Kani、Rust、e2e |
| 申請の期間の検証（60秒以上、上限以下） | `ticket_request_policy.rs` の `requested_duration` | Kani、Rust、e2e |
| 承認時の期間（恒久を一時で承認すると5分） | `ticket_request_policy.rs` の `resolved_duration` | Kani、SQLite |
| 有効化時の期間の再上限 | `ticket_request_policy.rs` の `activation_duration` | Kani、SQLite |
| 期間から有効期限の時刻への計算（ちょうどその期間か拒否。丸めや飽和をしない、パニックしない） | `warpgate-core/src/ticket_requests.rs` の `ticket_expiry`。申請時と有効化時に、書き込みの前に使う | Rust（境界値と乱数の総当たり `ticket_expiry_is_total_and_exact`）、SQLite（`security_invariant_an_unrepresentable_ticket_lifetime_is_refused`、`security_invariant_activation_refuses_an_unrepresentable_lifetime`）。`time` クレートの日時は Kani の範囲外 |
| 誰が申請を決定できるか | `warpgate-admin/src/api/ticket_requests_detail.rs`（`TicketRequestsManage` 権限） | e2e。証明の範囲外 |
| 決定できる申請の状態（保留中のみ、1回だけ） | `ticket_requests.rs` の `resolve_ticket_request`（`status = pending` の条件付き UPDATE） | e2e（承認・却下の流れ、権限）。同時に決定した場合のテストはなし。DB の条件なので証明の範囲外 |
| 誰がどの状態で有効化できるか | `ticket_request_policy.rs` の `activation`。同時実行は条件付き UPDATE | Kani、SQLite |
| ロールの期限と取り消し | SQL の条件（`UserRoleAssignment` の `revoked_at`、`expires_at`） | e2e（`test_role_expiry.py`、`test_role_access_ends_sessions.py`）。証明の範囲外 |
| 管理者による接続ごとの承認（`require_approval`） | `warpgate-core/src/approvals` | SQLite、e2e |
| クライアントが送る監査 ID（`WARPGATE_*`）の無視 | `session.rs` の `_channel_env_request` | e2e |
| 名前付きの操作の区分と許可、引数の対応、argv の組み立て | `warpgate-named-ops/src/decision.rs` | Kani、Rust |
| 名前付きの操作の要求の書式、引数の型、カタログの構文 | `warpgate-named-ops/src/request.rs`、`types.rs`、`catalog.rs` | Rust（全数・プロパティテスト）。文字列の処理なので Kani の範囲外 |
| Warpgate 側の名前付きの操作の検査（抜け道の要求、exec のみでない構成、壊れたカタログ、変更の操作の許可） | `warpgate-protocol-ssh/src/server/session.rs` の `NamedGate` | Rust、e2e（`test_named_operations.py`）。判定の中身は `warpgate-named-ops` と同じ |
| dispatcher の設定ファイルの所有者、実行アカウント、時間と出力の上限 | `warpgate-named-ops/src/bin/warpgate-dispatcher.rs` | Rust、e2e。証明の範囲外 |
| ログイン試行の制限 | `warpgate-core/src/login_protection` | Rust、e2e |
| MFA の認証要素の組み合わせ（PR #18、未マージ） | `warpgate-common/src/auth/mfa_policy.rs`、`policy.rs` | PR #18 の Kani と Rust（このブランチには含まない） |

## Kani の前提と範囲

Kani は実行時に呼ぶ [チケットの判定](../warpgate-common/src/ticket_policy.rs)、
[SSH の期限遷移](../warpgate-protocol-ssh/src/server/session_deadline.rs)、
[SSH チャネルポリシーの判定](../warpgate-common/src/ssh_channel_policy.rs)、
[チケット申請の判定](../warpgate-common/src/ticket_request_policy.rs) を、
コピーせずにそのまま読み込みます。各ハーネスの前提は次のとおりです。

| ハーネス | 入力の範囲と前提 |
| --- | --- |
| `ticket_redemption` | 時刻は UTC のナノ秒を `i128`、残回数は `i16`、寿命の上限は `u128` の全値。時計の正しさとロックは範囲外 |
| `ssh_session_deadline` | 単調時計の時刻を `u64` の全値で表す。比較だけを使うので、実行時の Tokio の単調時計と順序が同じであることを前提にする |
| `ssh_channel_policy` | 11 個のスイッチの全組み合わせと全種類。メニューの再確認は要求 2 件まで。要求から種類への対応は範囲外 |
| `named_operations` | 区分は 2 値、許可は真偽値の全組み合わせ。引数の対応は宣言 3 個まで・指定 4 個までの `u8` の名前（宣言の名前は互いに異なる前提）。argv は要素 3 個、各値 2 バイト、接頭辞 1 バイトまで。文字列の解析と型の検査は範囲外（Rust のテストで確認） |
| `ticket_requests` | 真偽値の全組み合わせ、申請の 3 状態、期間と上限は `Option<i64>` の全値。ロールを持つか、本人かは呼び出し側の DB 照会の結果を前提にする。期間から有効期限の時刻を計算する部分（`ticket_expiry`）は範囲外で、Rust のテストで扱う（上の表） |

どのハーネスもループの展開は最大 16 回（`--default-unwind 16`）で足ります。
`check.sh` は検証ファイルごとに 10 分の制限時間と 12 GiB のアドレス空間の上限を
付けて実行し、超えた場合は失敗にします。証明を通すためにこれらの上限を
引き上げることはしません。メモリを大量に使うことがあるため、Kani は GitHub
Actions（Linux x86-64）でだけ実行し、開発用の Mac では実行しません。

SQLite テストは、その判定を行ロック下で使う処理と申請のトランザクションを
確認します。DB エンジン、暗号実装、SSH の通信処理全体は証明の範囲外です。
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

CI と同じチェックは次のコマンドです（Linux x86-64 の CI 用。手元の Mac では実行しないこと）。

```sh
bash security/kani/check.sh
cargo test --locked -p warpgate-core --features sqlite --lib security_invariant
```
