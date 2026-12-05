# 名前付きの操作

AI エージェントがターゲットで実行できるものを、あらかじめ登録した操作と、
型の決まった引数だけに限る仕組みです。エージェントは自由なコマンドを送れず、
「操作名と `key=value` の引数」だけを送ります。

```text
unit-logs unit=nginx.service lines=50 since=2h
```

同じ判定を 2 か所で行います。

```mermaid
flowchart LR
    A["エージェント"] -->|"exec 要求"| W{"Warpgate<br/>カタログと型で検査"}
    W -->|拒否| X["SSH の失敗応答と監査イベント"]
    W -->|"正規化した要求"| D{"ターゲットの dispatcher<br/>root 所有のカタログで再検査"}
    D -->|拒否| Y["終了コード 126"]
    D -->|許可| P["登録したプログラムを<br/>シェルを通さず直接起動"]
```

- **Warpgate（踏み台）**: カタログを設定したターゲットでは、exec 要求をこの書式
  としてだけ解釈し、合わなければターゲットに届く前に断ります（Warpgate 側の設定は
  後述）。
- **dispatcher（ターゲット）**: エージェント用のアカウントは sshd の
  `ForceCommand` でこのプログラムしか動きません。同じ書式を、ターゲット上の
  root 所有のカタログでもう一度検査してから、プログラムを直接起動します。

どちらも同じクレート `warpgate-named-ops` の判定を使います。片方が破られても、
もう片方だけで止まります。

## カタログの書式

Git で管理するテキストファイルです。`#` で始まる行はコメントです。

```text
[operation unit-logs]
description = 1 つのユニットの最近のログ
class = read
run-as = warpgate-observe
timeout = 20
max-output = 262144
program = /usr/bin/journalctl
args = --no-pager --output=short-iso --lines={lines} --since=-{since} --unit={unit}
param unit = unit
param lines = integer 1-500
param since = duration 7d
```

| 項目 | 意味 |
| --- | --- |
| `[operation 名前]` | 操作名。`[a-z0-9][a-z0-9-]*`、64 文字まで。大文字小文字を区別し、同じ名前は 2 回定義できない |
| `description` | 説明。制御文字は不可 |
| `class` | `read`（読み取り）か `change`（変更） |
| `run-as` | プログラムを実行するアカウント |
| `timeout` | 秒（1〜3600）。超えたら停止して終了コード 124 |
| `max-output` | 標準出力と標準エラーの合計バイト数（1〜16 MiB）。超えたら停止して終了コード 125 |
| `program` | 正規化した絶対パス。シェルや `PATH` 検索は使わない |
| `args` | 空白で区切った要素の並び。要素はリテラルか、`{名前}`（前に固定の文字列を付けてよい。例 `--unit={unit}`） |
| `param 名前 = 型` | 引数の名前（`[a-z][a-z0-9_]*`）と型。宣言した引数はすべて `args` で使うこと |

知らない項目、重複した項目、宣言していない `{名前}`、使われない引数、`{` `}` の
書き間違いは、カタログ全体の読み込みを失敗させます。読み込みに失敗したカタログでは、
どの操作も実行できません。

## 要求の書式

`操作名 key=value key=value`（引数の順序は自由）。

- 区切りは半角スペース 1 つだけ。先頭・末尾・連続したスペース、タブ、改行、NUL、
  その他の制御文字、ASCII 以外の文字は拒否します。
- 引用符やバックスラッシュは特別扱いしません（引数の型がそれらを含む値を拒否します）。
- 全体で 2048 バイトまで、引数は 16 個まで。
- 宣言した引数はちょうど 1 回ずつ必要です。重複、不足、宣言していない引数は拒否します。
- 操作名と引数名は大文字小文字を区別します（`Uptime` は存在しない操作）。

## 引数の型

利用者が正規表現を書く方式ではなく、組み込みの型から選びます。どの型も、
空白・制御文字を含む値、`-` で始まる値（オプションと誤解される値）、長すぎる値
（パス 1024 バイト、その他 255 バイト）を拒否します。合わない値は調整せず拒否します。

| 型 | 書き方 | 受け付ける値 |
| --- | --- | --- |
| 列挙 | `enum tcp,udp` | 列挙した語のどれか（語は `[a-z0-9][a-z0-9._-]*`） |
| systemd のサービス | `service` | `NAME.service` だけ（`NAME` は `[A-Za-z0-9:_.-]`）。テンプレートのインスタンス（`@` を含む名前）は不可。`.target` などほかの種類も不可 |
| systemd ユニット | `unit` | `[A-Za-z0-9:_.@-]` で、`.service` `.socket` `.timer` `.target` `.mount` `.path` `.slice` `.scope` `.device` のどれかで終わる。`@` は 1 つまで。`.` や `-` で始まらない |
| 整数 | `integer 1-500` | 符号なし 10 進、先頭の 0 なし、範囲内（範囲は 0〜10 億） |
| パス | `path /var/log,/etc/nginx` | 正規化した絶対パス（`//`、`.`、`..`、末尾の `/` なし、各要素は `[A-Za-z0-9._+@-]`）で、どれかの接頭辞と同じか、その下（要素単位。`/var/logx` は不可）。dispatcher は実際のファイルを解決し、シンボリックリンクを含むパスや存在しないパスを拒否する |
| 期間 | `duration 7d` | `30s` `15m` `2h` `1d` の形で、1 秒以上かつ上限以下（上限は 366 日まで） |
| パッケージ名 | `package` | Debian の規則 `[a-z0-9][a-z0-9+.-]+`、128 文字までで、最後の文字は英小文字か数字。dispatcher はさらに、その名前のパッケージがちょうどインストールされていることを `/var/lib/dpkg/status` で確かめる |
| コンテナ名 | `container` | `[A-Za-z0-9][A-Za-z0-9_.-]*`、128 文字まで |

`service` と `package` の制限の理由:

- `systemctl restart` は止まっているユニットを起動し、`reboot.target`、
  `poweroff.target`、`rescue.target` のような種類も受け付けます。テンプレート
  （`serial-getty@.service` など）は、インスタンス名だけで新しいもの（例えば新しい
  ログイン端末）を起動できます（systemd.unit(5)）。見本の `restart-unit` は
  `service` 型に限り、さらに `try-restart`（動いているときだけ再起動し、止まっている
  ユニットには何もしない。systemctl(1)）を使います。`systemd-reboot.service` の
  ような停止・再起動用のサービスも、動いていないので何も起きません。
- apt-get の install は、名前の末尾の `-` を「削除」、`+` を「インストール」と読みます。
  `=版`、`/リリース`、`:アーキテクチャ` も特別な意味を持ちます（`=` `/` `:` は型で
  不可）。名前に `.` `?` `*` を含み、その名前のパッケージが無いときは正規表現として
  扱います（apt-get(8)、install。bookworm でも trixie でも同じ）。型は末尾の `-` `+`
  `.` を拒否し、dispatcher はインストール済みのパッケージとちょうど同じ名前で
  あることを確かめるので、正規表現として読まれることもありません。`g++` のように
  `+` で終わる実在のパッケージは扱えません。

値は、カタログで宣言した 1 つの要素の中にだけ入ります。値に何が含まれていても、
プログラムに渡す引数の数は変わりません。

## 読み取りと変更の区分

判定は「許可された操作の集合」を受け取ります。

- **変更の操作は、名前で許可されたときだけ実行できる。読み取りの操作は、読み取りが
  許可されているか、名前で許可されたときに実行できる。**
- ターゲットそのものの許可（常時の許可）では、読み取りはすべて許可し、変更の操作は
  ターゲットの設定（dispatcher では `/etc/warpgate-dispatcher/allow-change`、Warpgate
  ではターゲットの設定）で名前を挙げたものだけを許可します。既定では変更の操作は
  どれも動きません。
- それを超える操作は、チケットで期限つきで付与します（次の節）。

## チケットで付与する操作（第 2 段階）

ロールで使えるターゲットについて、常時の許可を超える操作を、承認したチケットの
期限のあいだだけ許可します。例えば「あるソフトウェアの更新に要る操作」をバンドルと
してまとめておけば、そのバンドルを期限つきで付与するだけで済みます。

- 付与を求められるのは、ロールで使えるターゲットだけ。ロールのないターゲットへの
  アクセス（チケットのもう 1 つの意味）とは別で、ターゲットを開くことはありません。
- 操作の付与を求める申請は、自動では承認せず、必ず人が承認する。`agents.auto_approve`
  やターゲットの設定に関係なく、管理画面か、条件を満たせば Slack・Discord のボタンで
  決めます（[Slack](slack.md)、[Discord](discord.md) の `chat_approval.elevated`）。
- 申請が名前に挙げるのは、ターゲットの**バンドル**か、**1 つの操作**（すべての引数の
  値つき。`upgrade-package package=nginx`）のどちらか 1 つです。
- 申請したとき、付与する中身（操作の行）を申請に写して保存します。承認者が見て承認
  するのはこの写しで、後でバンドルを書き換えても広がりません。有効化（チケットの
  発行）のとき、ターゲットが今も同じ中身を出せるかを確かめ、変わっていれば有効化を
  断ります（`grant_changed`。`TicketActivationRefused1` の `reason` に記録）。
- チケットが許可するのは、承認したバンドル（または操作）に書かれた操作と値だけで、
  チケットの期限まで。期限（期限の時刻ちょうどを含む）を過ぎると、同じセッションでも
  付与した操作は動きません。期限前に始まった操作は、カタログの `timeout` まで続きます。
  セッション自体は閉じず、常時の許可の範囲はそのまま使えます。
- セッションが使うのは、そのセッションを開いたチケットの付与だけです。同じエージェントの
  別のチケットの付与は数えません。有効な付与のないセッションは、これまでとまったく
  同じに判定する（ユーザーとしてログインしたセッション、付与のないチケット、期限を
  過ぎた付与）。
- チケットの長さの上限は、ターゲットとグローバルのチケットの上限、バンドルの
  `max-duration`、ターゲットの `max_elevation_seconds`（既定 30 分）のうち最も短いものです。
- 恒久アクセスとしては申請も承認もできません。

### バンドルの書式

ターゲットの `named_operations.bundles` に、カタログと同じ形のテキストで書きます。

```text
[bundle package-update]
description = パッケージ一覧を更新し、nginx を更新する
max-duration = 30m
operation = refresh-package-lists
operation = upgrade-package package=nginx,nginx-common
```

| 項目 | 意味 |
| --- | --- |
| `[bundle 名前]` | `[a-z0-9][a-z0-9-]*`、40 文字まで。`/` は使えない（エージェントの提案に取っておく） |
| `description` | 説明 |
| `max-duration` | このバンドルを付与するチケットの最長（`1m`〜`7d`） |
| `operation` | カタログの操作名と、必要なら `引数=値,値` で、その引数に許す値。書かなかった引数は、型に合う値なら何でもよい |

- バンドルに値を書いた引数は、書いた値のどれかでなければならない。値は文字列として
  比べます（`2h` と `120m` は別の値）。
- カタログにない操作、宣言していない引数、型に合わない値を書いたバンドルは、どの
  申請にも使えません（エージェントの一覧にも出ません）。
- バンドルはカタログを超えません。Warpgate は先にカタログと型で検査し、バンドルは
  その上にかける追加の条件だけです。
- 同じ操作を 1 つのバンドルに 2 回は書けません。バンドルは 1 ターゲットに 64 個、
  1 つに操作 32 行、1 つの引数に値 16 個までです。

バンドルの変更は、カタログや `allow_change` と同じターゲットの設定です（管理ロールの
「Targets edit」、監査イベント `ResourceChanged1`、GitOps では `Target` の
`named_operations.bundles` と `max_elevation_seconds`）。

### ターゲット側（dispatcher）での扱い

dispatcher はチケットを見られません。チケットで付与する変更の操作は、ターゲットの
`/etc/warpgate-dispatcher/allow-change` にも名前を挙げておく必要があります。Warpgate は
チケットごとにその一部だけを通します。

**つまり、ターゲット側で守られるのは「`allow-change` に挙げた操作だけ」で、
「承認したチケットの分だけ」ではありません。** Warpgate が破られたとき、または
エージェント用のアカウントに直接入られたときは、`allow-change` に挙げた変更の操作を、
型に合う任意の引数で、いつでも実行できます（カタログにないものとシェルは、これまで
どおり動きません）。`allow-change` には、どこかのバンドルが使う変更の操作だけを挙げて
ください。

### エージェントから見えるもの

エージェントは `warpgate-agent ops <ターゲット>`（API の `GET /agent/operations`）で、
ロールで使えるターゲットのカタログの操作（名前、区分、説明、引数の型、チケットなしで
動くかどうか）と、使えるバンドルを読めます。付与を求めるには、何があるかを知る必要が
あるためです。ロールのないターゲットや名前付きの操作のないターゲットでは、何も
返しません（`not_elevatable`）。

申請と有効化で返す理由のコード:

| コード | 意味 |
| --- | --- |
| `not_elevatable` | ロールのないターゲット、名前付きの操作のないターゲット、カタログが読み込めないターゲット |
| `unknown_bundle` | そのバンドルがない、またはカタログを超えている |
| `invalid_operation` | 操作がカタログにない、または引数が合わない（`--operation`） |
| `grant_changed` | 承認したあとで、ターゲットが同じ中身を出せなくなった。申請し直す |

## dispatcher

### 権限の切り替え方の比較

| 案 | 内容 | 判断 |
| --- | --- | --- |
| dispatcher を setuid にする | 自作プログラムに root の権限を持たせる | 不採用。依頼のとおり避ける。自作コードの欠陥がそのまま root の欠陥になる |
| 操作ごとの sudo 規則 | プログラムと引数を sudoers に列挙する | 不採用。型つきの引数は sudoers の書式で表せず、ワイルドカードを使うと広すぎる |
| systemd のサービスに依頼する | root のデーモンがソケットで要求を受ける | 不採用。常駐するデーモンと独自の通信路が増え、守る範囲が広がる |
| グループの権限だけで動かす | `systemd-journal` などのグループに入れる | 読み取りの一部には足りるが、変更の操作ができない。読み取りの実行アカウントには併用する |
| **dispatcher 自身を sudo で再実行する（採用）** | 第 1 段階（エージェントのアカウント）が検査し、`sudo -n -u 実行アカウント -- dispatcher --stage2 -- 要求` で自分を再実行する。第 2 段階が実行アカウントの権限で**もう一度**検査し、プログラムを直接起動する | sudo は標準の仕組みで、実行のたびに sudo の記録が残る。sudoers の規則は「dispatcher の第 2 段階」だけに限られ、エージェントが sudo の規則を直接呼べたとしても、第 2 段階の検査を通らない要求は動かない。読み取りの操作は root にならない |

`run-as` がエージェントのアカウントと同じ操作は、sudo を使わずにその場で起動します。

### 起動のしかた

- シェルを通さず、`program` と組み立てた引数の配列で直接起動します。
- 環境変数はすべて消し、`PATH=/usr/sbin:/usr/bin:/sbin:/bin`、`LANG`/`LC_ALL=C.UTF-8`、
  `HOME=/`、`DEBIAN_FRONTEND=noninteractive`、ページャーと色を切る変数だけを渡します。
- 作業ディレクトリは `/`、標準入力は空です。
- プログラムのファイルが root 所有で、グループやその他から書き込めないことを確認します。
- プログラムは専用のプロセスグループで動かします。プログラムが動いているあいだに
  時間か出力の上限を超えたら、グループ全体を `SIGKILL` で止めます（`/bin/kill` か
  `/usr/bin/kill` を使う）。止めたあと出力のパイプを待つのは 2 秒までです。
- プログラム自身が終わったら、出力のパイプを待つのは 2 秒までです。そのあと、
  グループに残ったものを止め、プログラム自身の終了コードを返します。プログラムが
  起動して残したものが終了後に書いた出力は、2 秒で打ち切られます。どちらの場合も、
  dispatcher は上限の時間と数秒のうちに必ず戻ります。
  プログラムが自分で別のセッションやプロセスグループに移したもの（デーモンなど）は
  止まりません。
- 実行中のアカウントは実効ユーザー ID（`/proc/self/status`）で判定します。
- 起動、アカウントの切り替え、拒否、内部エラー、終了コードを syslog（`auth`）に
  1 行ずつ送ります。各行には段階（1 か 2）、接続元（sshd が渡す `SSH_CONNECTION`。
  第 2 段階では sudo が環境を消すので空）、読み取れた場合は操作名、要求（512 バイト
  まで、表示できない文字はエスケープ）が入ります。**送信は確実ではありません。**
  `/dev/log` が無い、あふれているなどで送れないときは、その行は失われ、操作はその
  まま実行されます。確実な記録が必要なら、ターゲットの auditd で dispatcher の
  実行を記録してください。

終了コード: プログラム自身のもの、124 時間切れ、125 出力の上限、126 拒否、70 内部エラー。

### ターゲットに置くもの（Ansible のロールで用意するもの）

| パス | 所有者・権限 | 内容 |
| --- | --- | --- |
| `/usr/local/libexec/warpgate-dispatcher` | `root:root` `0755` | dispatcher（`cargo build --release -p warpgate-named-ops --target x86_64-unknown-linux-musl` で静的リンクできる。依存クレートなし） |
| `/etc/warpgate-dispatcher/` | `root:root` `0755` | 設定のディレクトリ。`/etc` も含めて root 以外が書き込めないこと（dispatcher が確認する） |
| `/etc/warpgate-dispatcher/catalog` | `root:root` `0644` | カタログ。Warpgate に設定するものと同じ内容 |
| `/etc/warpgate-dispatcher/allow-change` | `root:root` `0644`（無くてよい） | 実行を許す変更の操作名を 1 行に 1 つ |
| エージェント用アカウント（例 `warpgate-agent`） | ログインシェルは `/bin/sh`（sshd は `ForceCommand` をこのシェル経由で起動するため、`nologin` では動かない。`ForceCommand` があるので、シェルを自由には使えない） | Warpgate からの SSH の接続先。パスワードは無効にし、Warpgate の鍵だけを `authorized_keys` に置く |
| 実行用アカウント（例 `warpgate-observe`） | パスワードなし、シェル `/usr/sbin/nologin` | 読み取りの操作を実行する。ログを読む場合は `systemd-journal` グループ |
| `/etc/ssh/sshd_config.d/warpgate-agent.conf` | `root:root` `0644` | 下記 |
| `/etc/sudoers.d/warpgate-dispatcher` | `root:root` `0440`（`visudo -c` で検査） | 下記 |

```sshconfig
Match User warpgate-agent
    ForceCommand /usr/local/libexec/warpgate-dispatcher
    PermitTTY no
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitUserRC no
    PermitTunnel no
```

環境変数: このアカウントにはクライアントの環境変数を渡しません。`AcceptEnv` は
足し算で、`Match` の中から全体の設定を打ち消すことはできません（sshd_config(5)）。
配布元の既定の `AcceptEnv LANG LC_*`（Debian）を全体の設定から外し、必要なら
ほかのアカウントの `Match` の中に書いてください。Warpgate は名前付きの操作の
ターゲットへ `env` の要求を送らず、dispatcher はプログラムに固定の環境変数だけを
渡します。

```text
# /etc/sudoers.d/warpgate-dispatcher
Defaults!/usr/local/libexec/warpgate-dispatcher env_reset, !requiretty
warpgate-agent ALL=(warpgate-observe, root) NOPASSWD: /usr/local/libexec/warpgate-dispatcher --stage2 -- *
```

`(warpgate-observe, root)` には、カタログの `run-as` に現れるアカウントだけを書きます。
変更の操作を使わないターゲットでは `root` を書きません。

## Warpgate 側の設定

SSH ターゲットの設定 `options.named_operations` に、カタログの本文、実行を許す
変更の操作の名前、チケットで付与できるバンドル、付与するチケットの最長を置きます（管理画面ではターゲットの「Named operations」、
GitOps では次のとおり）。

```yaml
apiVersion: warpgate/v1
kind: Target
metadata:
  name: web-observe
spec:
  roles: [agents]
  options:
    ssh:
      host: target.example.internal
      username: warpgate-agent
      channel_policy:
        exec: true
      named_operations:
        catalog: |
          [operation uptime]
          description = 稼働時間と負荷
          class = read
          run-as = warpgate-observe
          timeout = 5
          max-output = 4096
          program = /usr/bin/uptime
        allow_change: []
        bundles: ""                 # チケットで付与できるバンドル（上の書式）
        max_elevation_seconds: 1800 # 操作を付与するチケットの最長（既定 30 分）
```

- **カタログを設定したターゲットでは、チャネルポリシーが exec だけを許すときに限って
  操作を実行します。** それ以外のチャネルポリシー（シェル、PTY、SFTP、転送のどれかを
  許す）では、exec の要求をすべて拒否します（理由 `channel_policy_not_exec_only`）。
  設定を保存する時点では拒否せず、実行時に安全側に倒します。管理画面は警告を出します。
- カタログが読み込めないときは、すべて拒否します（理由 `catalog_invalid`）。
- 受け付けた要求は、正規化した形（引数をカタログの順に並べ直したもの）に置き換えて
  ターゲットへ送ります。ターゲットの dispatcher が受け取るのは、Warpgate が検査した
  文字列そのものです。
- ターゲット選択メニューからは選べません（メニューで出した要求は、この検査を通らずに
  ためられるため）。接続するときにターゲット名を指定します。
- Web SSH はチャネルポリシー（シェルと PTY が必要）で開けません。
- クライアントの `env` の要求（環境変数）はターゲットへ送らず、`SshChannelDenied1`
  （`kind` は `env`）として記録します。ターゲットへ届くのは、正規化した要求の 1 行だけです。
- Warpgate がチャネルを特定できない要求は受け付けません（理由 `unknown_channel`）。
  受け付けたものには必ず終了の記録が 1 つ残るようにするためです。

### 監査と記録

| イベント | 内容 |
| --- | --- |
| `SshNamedOperationRequested1` | 受け付けた操作。`operation`、正規化した `request`、`target_name`、`user`、`session`、`channel_id`、許可の出どころ `via`（`standing` 常時の許可、`ticket` チケットの付与）、`via` が `ticket` のときはチケットの `ticket_id` とバンドル名 `bundle` |
| `SshNamedOperationDenied1` | 拒否。`reason`（`malformed` `too_long` `unknown_operation` `unknown_argument` `duplicate_argument` `missing_argument` `invalid_value` `not_permitted` `catalog_invalid` `channel_policy_not_exec_only` `menu_selection` `unknown_channel`）と、表示用に制御文字をエスケープした要求（512 バイトまで）。チケットの付与の状態 `grant`（`none` `live` `expired` `unreadable`）と `ticket_id` |
| `SshNamedOperationFinished1` | 終了。受け付けた操作ごとにちょうど 1 つ。`operation`、終わり方の `ended`（`exit_status` 終了コードあり、`exit_signal` シグナルで終了、`closed_without_status` 終了コードもシグナルも無くチャネルが閉じた、`session_ended` 実行中にセッションが終わった）、`exit_code`、`signal` |
| `SshChannelDenied1`（`kind` が `env`） | 名前付きの操作のターゲットで拒否した環境変数の要求。変数名（64 バイトまで、エスケープ済み） |
| `SshExecRequested1` | 従来どおり。正規化した要求が記録される |

出力は、従来の exec の記録（セッションの録画）に残ります。出力の量は、ターゲットの
dispatcher がカタログの `max-output` で打ち切ります。

## 見本のカタログ

`warpgate-named-ops/catalog/debian-ubuntu.catalog` に Debian/Ubuntu 用の見本があります。
読み取りの操作は、ユニットの状態、失敗したユニット、ユニットのログ、更新可能な
パッケージ、パッケージの版、カーネルの版、OS の版、待ち受けポート、ディスク使用量、
メモリ、稼働時間、コンテナの CPU・メモリの使用量です。変更の操作は、ユニットの再起動、パッケージ
一覧の更新、1 つのパッケージの更新の 3 つです。

次の操作は、出力に秘密が出うるため見本に入れていません。

| 入れなかった操作 | 理由 |
| --- | --- |
| 任意のファイルの表示（`cat {path}` など） | 設定ファイルにパスワード、API キー、秘密鍵が書かれていることが多い。パスの型で接頭辞を絞っても、その下に秘密のファイルが置かれうる |
| 環境変数の表示（`env`、`/proc/*/environ`） | サービスの秘密を環境変数で渡すことが一般的 |
| `docker inspect` | コンテナの環境変数（秘密を含むことが多い）をそのまま出力する |
| `systemctl show` | `Environment=` などのプロパティに秘密が含まれうる |
| `ps` の環境変数付き表示、全コマンドライン | コマンドラインの引数で秘密を渡すプログラムがある |

見本に入れたものの注意点:

- `unit-logs` は、アプリが秘密をログに書くと、それも出力します。ログを見せてよい
  ユニットが決まっているなら、`unit` 型ではなく `enum` 型で列挙してください。
- `unit-status` は `systemctl status` ではなく `systemctl list-units` を使います。
  `systemctl status` はユニットのプロセスのコマンドラインを表示するためです。
- `containers` は `docker ps` ではなく `docker stats --no-stream` を使い、コマンド
  ラインを表示しません（`docker ps` は省略したコマンドラインを、`--no-trunc` では
  全部を表示します）。root で動かします。Docker のソケットに触れられる権限は root と
  同等なので、`docker` グループに入れても実質は同じです。dispatcher の引数の制限
  だけが守りになります。

## 守れること・守れないこと

守れること:

- 登録していない操作、型に合わない引数、決まった書式以外の要求は、Warpgate と
  ターゲットの両方で拒否されます。
- シェルを通さないので、`;` `|` `&&` `$()` 引用符などはただの文字（そして型で拒否）です。
- 引数の値は 1 つの要素の中にとどまり、`-` で始まらないので、別のオプションには
  なりません。
- 変更の操作は、名前で許可しない限り動きません。

守れないこと（ターゲット側で別に対策が必要なこと）:

- 登録したプログラム自身の動き。例えば `apt-get install` はパッケージのスクリプトを
  root で実行します。変更の操作は、実行されるものすべてを信頼する前提です。
- 出力に含まれる秘密。どの操作の出力を見せてよいかは、カタログのレビューで判断します。
- パスの検査と実行のあいだに、ファイルがシンボリックリンクに置き換えられる競合
  （TOCTOU）。パスの型は、書き込める人がいない場所だけに使ってください。
- 時間切れで止められるのは、プログラムのプロセスグループの中だけです。プログラムが
  `setsid` などで外へ出したプロセスは止まりません。
- 変更の操作を途中で止めた結果。例えば `apt-get` を時間切れで止めると、dpkg が
  パッケージの展開や設定の途中で終わり、パッケージが「half-installed」や
  「half-configured」の状態で残ることがあります。dpkg のロックはプロセスの終了で
  外れますが、次の apt-get は「dpkg was interrupted」で止まり、管理者が
  `dpkg --configure -a` を実行する必要があります（カタログには入れていません）。
  変更の操作の `timeout` は十分に長くしてください。
- dispatcher の syslog の記録は確実ではありません（上記）。
- Warpgate はパスが実在するか、シンボリックリンクかを確かめられません（dispatcher が
  確かめます）。

## カタログのレビューの観点

1. 出力に秘密が出ないか（上の表）。出るなら入れない。
2. `program` がそれ自体でシェルや任意のコマンドを起動できないか（`bash -c`、`find -exec`、
   `awk`、`less`、`vim`、`env`、`xargs`、`git -c` などは入れない）。
3. 引数の値でプログラムの動きが大きく変わらないか。値はオプションにはならないが、
   ファイル名やユニット名として何を指せるかは型で絞る。`enum` で足りるなら `enum`。
4. `run-as` は必要最小限か。読み取りは root にしない。
5. `class` は正しいか。少しでもターゲットの状態を変えるものは `change`。
6. `timeout` と `max-output` は妥当か。
7. sudoers の `( … )` に、必要なアカウントだけが並んでいるか。

## 検証

| 性質 | 確認方法 |
| --- | --- |
| 変更の操作は名前で許可されたときだけ実行でき、読み取りの許可では動かない | Kani |
| 宣言した引数はちょうど 1 回ずつ与えられ、それ以外は与えられない（重複、不足、未知の引数は拒否） | Kani |
| カタログの各要素は argv のちょうど 1 要素になり、値はその要素の中にだけ入る | Kani（固定長の小さな配列）と、全バイト値・乱数による Rust のテスト |
| 要求の書式、型の検査、`;` `|` `&&` `$()` 改行 NUL 引用符 `--` 長さ 大文字小文字 パスの脱出 | Rust のテスト（全数とプロパティテスト）。文字列の処理は Kani の範囲外 |
| 受け付けた要求の正規化した形が、同じ判定になる | Rust のプロパティテスト |
| dispatcher の起動、時間と出力の上限、設定ファイルの所有者の確認 | Rust のテストと e2e |
| チケットが許可するのは、承認したバンドル（または操作）の操作だけで、期限まで | Kani（`ticket_grants` と `permits`）と Rust のテスト |
| 有効な付与のないセッションは、これまでとまったく同じに判定する | Kani と、要求ごとに付与なしと期限切れの付与を比べる Rust のテスト |
| バンドルに値を書いた引数は、書いた値のどれかでなければならない | Kani（`values_within`、固定長の小さな配列） |
| バンドルはカタログを超えない（カタログの検査が先で、バンドルは追加の条件） | Rust のテスト（カタログに合わない値を並べたバンドルでも拒否されること）。`decide` の文字列の処理は Kani の範囲外 |
| セッションは自分のチケットの付与だけを使う | 構造（ゲートはそのセッションを開いたチケットの付与だけを受け取り、ほかを探さない）と Rust のテスト |
| 操作の付与を求める申請は自動で承認しない。付与を求められるのはロールで使えるターゲットだけ | Kani（`security/kani/ticket_requests.rs`） |
| チャットで決めるのは `chat_approval.elevated` がオンのときだけ | Kani（`security/kani/chat_approval.rs`） |

Kani は `security/kani/named_operations.rs` が `warpgate-named-ops/src/decision.rs` を
そのまま読み込みます。変異テスト（`security/kani/mutations.tsv`）で、判定を 1 行
壊すと証明が失敗することを CI で毎回確かめます。
