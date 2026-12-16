// Japanese texts of the web UI, keyed by the English text in the components.
//
// Written and reviewed with an LLM (Claude); corrections by Japanese readers
// are welcome.
// The build turns the components' English texts into lookups in this table
// (fork-i18n/preprocess.js). A text missing here is shown in English.
// `node fork-i18n/check.js` lists missing and unused entries; texts that stay
// English on purpose (example values, product names) are listed in
// fork-i18n/kept-in-english.txt.
//
// {0}, {1}... are values filled in at run time; keep each of them, except an
// English plural suffix ('' or 's'), which Japanese drops. Some entries are
// pieces of one sentence split by a link or an emphasised word: they are
// shown in the English order, so read the component before changing them.
//
// Style
// Labels, buttons, headings, menu items, column headers: short noun phrases (保存, 削除, ターゲットを追加). No 「〜する」 on buttons unless needed.
// Sentences (help texts, descriptions, confirmations, errors): です・ます調, end with 。 (or ？ for questions).
// Half-width space between Japanese and Latin words/numbers: 「SSH 鍵」「{0} 件」「API トークン」.
// Full-width （） around Japanese text in parentheses: 「有効期限（任意）」. Keep ASCII parentheses around pure ASCII content.
// Colon before a value: full-width 「：」 e.g. 「理由：{0}」.
// Keep a key's {0}, {1}... exactly once each, unless the placeholder is an English plural suffix (its value is '' or 's'); such a placeholder is dropped in Japanese.
// Lower-case English headings (e.g. "tickets", "add a role") are page titles: translate as normal titles (「チケット」「ロールを追加」).
// Fragments: some texts are pieces of one sentence split by a link or <em>/<strong>/<code> element. Read the source file to see the whole sentence and translate each piece so the pieces read naturally IN THE SAME ORDER (Japanese word order may force you to move words between pieces; that is fine as long as each piece is placed where the English piece was).
//
// Terms
// target ターゲット / target group ターゲットグループ / role ロール / access role アクセスロール / admin role 管理権限ロール / admin, administrator 管理者 / user ユーザー / agent エージェント
// ticket チケット / self-service セルフサービス / ticket request, request (for a ticket) 申請 / requests (status page of ticket requests) 申請 / approve 承認 / deny 却下 / approval 承認 / pending 保留中 (awaiting: 対応待ち)
// session セッション / recording 録画 (session recordings) / log ログ / audit log 監査ログ
// credential 認証情報 / password パスワード / public key 公開鍵 / private key 秘密鍵 / key 鍵 / certificate 証明書 / host key ホスト鍵 / known hosts 既知のホスト / passphrase パスフレーズ
// one-time password, OTP ワンタイムパスワード (OTP alone stays OTP) / MFA 多要素認証 / second factor 2 要素目 / API token API トークン / token トークン / secret シークレット / secret backend シークレットバックエンド
// log in / sign in ログイン / log out ログアウト / authentication 認証 / authorize 許可 / permission 権限 / policy ポリシー / auth policy 認証ポリシー
// settings, config, configuration 設定 / parameters パラメーター / options オプション / GitOps GitOps / sync 同期 / dry run ドライラン / managed (by GitOps) GitOps 管理 / unmanaged 管理外 / prune 削除（prune）only where needed
// create 作成 / add 追加 / edit 編集 / update 更新 / save 保存 / delete 削除 / remove 外す (from a list/assignment) / revoke 失効 / cancel キャンセル / close 閉じる / copy コピー / download ダウンロード / import インポート / export エクスポート / generate 生成 (button: 作成) / apply 適用 / test connection 接続テスト / enable 有効にする / enabled 有効 / disabled 無効 / default デフォルト / optional 任意 / required 必須
// expiry, expires 有効期限 / expired 期限切れ / never なし (as a value) / unlimited 無制限 / duration 期間 / timeout タイムアウト
// host ホスト / port ポート / address アドレス / protocol プロトコル / source IP 送信元 IP / bandwidth 帯域幅 / rate limit レート制限 / lockout ロックアウト / block ブロック / brute-force ブルートフォース
// web terminal / Web SSH Web ターミナル / in-browser ブラウザー内 / browser ブラウザー / connection instructions 接続方法 / port forwarding ポートフォワーディング / reverse proxy リバースプロキシ
// webhook Webhook / repository リポジトリ / branch ブランチ / commit コミット / storage ストレージ / bucket バケット / region リージョン / endpoint エンドポイント
// label ラベル / name 名前 / description 説明 / type 種類 / status 状態 (status page title: ステータス) / details 詳細 / search 検索 / filter 絞り込み / all すべて / none なし
// Status (top nav) ステータス / Manage (top nav) 管理 / Log (top nav) ログ / Config (top nav, sidebar) 設定

const ja: Record<string, string> = {
    // admin/App.svelte (and others)
    Config: '設定',
    Menu: 'メニュー',
    Status: 'ステータス',
    Manage: '管理',
    Log: 'ログ',
    'Issues found:': '問題が見つかりました：',
    'GitOps sync is failing:': 'GitOps の同期に失敗しています：',
    Details: '詳細',
    // admin/CertificateCredentialModal.svelte
    'Certificate has been issued': '証明書が発行されました',
    "You must download the private key and the certificate now - you won't be able to access them later.":
        '秘密鍵と証明書を今すぐダウンロードしてください。後からアクセスすることはできません。',
    'Certificate label': '証明書のラベル',
    'A private key will be generated locally in your browser.':
        '秘密鍵はブラウザー内でローカルに生成されます。',
    "You'll need to save it after the certificate is issued.":
        '証明書の発行後に保存する必要があります。',
    'Store certificate and private key in this browser for kubeconfig generation':
        'kubeconfig 生成用に証明書と秘密鍵をこのブラウザーに保存',
    'Issue certificate': '証明書を発行',
    'Save certificate': '証明書を保存',
    'Save private key': '秘密鍵を保存',
    'Copy both as kubeconfig': '両方を kubeconfig としてコピー',
    Close: '閉じる',
    'Failed to generate key pair. Please try again.':
        '鍵ペアの生成に失敗しました。もう一度お試しください。',
    'Please provide a label': 'ラベルを入力してください。',
    'Failed to generate certificate. Please try again.':
        '証明書の生成に失敗しました。もう一度お試しください。',
    // admin/ChangePasswordModal.svelte
    'Enter the new password again': '新しいパスワードをもう一度入力',
    'The two passwords do not match.': '2 つのパスワードが一致しません。',
    'The old password stops working as soon as the new one is saved.':
        '新しいパスワードを保存すると、古いパスワードはすぐに使えなくなります。',
    // admin/CreateOtpModal.svelte
    'OTP QR code': 'OTP の QR コード',
    Copy: 'コピー',
    'Install a TOTP authenticator app, such as': 'TOTP 認証アプリ（たとえば',
    ', or use your password manager.':
        '）をインストールするか、パスワードマネージャーを使用してください。',
    'Initialize it using the code on the left.':
        '左のコードを使って初期設定してください。',
    'Type the one-time password generated by the app below:':
        'アプリが生成したワンタイムパスワードを以下に入力してください：',
    'One-time password': 'ワンタイムパスワード',
    Confirm: '確認',
    Cancel: 'キャンセル',
    // admin/CreatePasswordModal.svelte
    'Enter a new password': '新しいパスワードを入力',
    'New password': '新しいパスワード',
    'Password must meet the following requirements:':
        'パスワードは次の要件を満たす必要があります：',
    'Must contain a digit': '数字を含める必要があります',
    'Must contain a lowercase letter': '小文字を含める必要があります',
    'Must contain an uppercase letter': '大文字を含める必要があります',
    'Must contain a special character': '記号を含める必要があります',
    'Must be longer': 'もっと長くする必要があります',
    Create: '作成',
    // admin/Log.svelte
    'user audit log: UID': 'ユーザー監査ログ：UID',
    'access role audit log: ID': 'アクセスロール監査ログ：ID',
    'admin role audit log: ID': '管理権限ロール監査ログ：ID',
    log: 'ログ',
    'Audit log only': '監査ログのみ',
    'This is the global system and session log. Tick "audit log only" for important events. You can forward this log to your SIEM.':
        'システム全体とセッションのログです。重要なイベントのみを表示するには「監査ログのみ」にチェックを入れてください。このログは SIEM に転送できます。',
    // admin/PublicKeyCredentialModal.svelte
    Label: 'ラベル',
    'Public key in OpenSSH format': 'OpenSSH 形式の公開鍵',
    Save: '保存',
    // admin/SsoCredentialModal.svelte
    'E-mail': 'メールアドレス',
    'Subject (sub)': 'サブジェクト (sub)',
    "You don't have any SSO providers configured. Add them to your config file first.":
        'SSO プロバイダーが設定されていません。先に設定ファイルに追加してください。',
    'SSO provider': 'SSO プロバイダー',
    Any: 'すべて',
    // admin/TlsConfiguration.svelte
    'TLS mode': 'TLS モード',
    Required: '必須',
    Preferred: '優先',
    Disabled: '無効',
    'Verify certificate': '証明書を検証',
    'Crypto level': '暗号レベル',
    Normal: '標準',
    'Post-quantum key exchange only': '耐量子鍵交換のみ',
    // admin/config/AccessRole.svelte
    role: 'ロール',
    Name: '名前',
    Description: '説明',
    'Automatically assign to all new users':
        'すべての新規ユーザーに自動的に割り当てる',
    'Assigned users': '割り当てられたユーザー',
    'This role has no users assigned to it':
        'このロールに割り当てられたユーザーはいません',
    'Assigned targets': '割り当てられたターゲット',
    'This role has no targets assigned to it':
        'このロールに割り当てられたターゲットはありません',
    'Audit log': '監査ログ',
    Update: '更新',
    Remove: '削除',
    'Delete role {0}?': 'ロール {0} を削除しますか？',
    // admin/config/AccessRoles.svelte
    roles: 'アクセスロール',
    'which targets users can connect to':
        '接続できるターゲットを決めるロールです。管理画面の権限は「管理権限ロール」で決めます。',
    'Add a role': 'ロールを追加',
    // admin/config/AdminRole.svelte
    'admin role': '管理権限ロール',
    Permissions: '権限',
    'This admin role has no users assigned to it':
        'この管理権限ロールに割り当てられたユーザーはいません',
    'Delete admin role {0}?': '管理権限ロール {0} を削除しますか？',
    'You hold this admin role, so you cannot delete it or take permissions away from it. Another administrator can.':
        'この管理権限ロールはあなた自身に割り当てられているため、削除することも権限を減らすこともできません。ほかの管理者なら行えます。',
    // admin/config/AdminRolePermissionsBadge.svelte
    permission: '権限',
    permissions: '権限',
    // admin/config/AdminRoles.svelte
    'You have no permission to manage admin roles.':
        '管理権限ロールを管理する権限がありません。',
    'admin roles': '管理権限ロール',
    'permissions for administrators':
        '管理画面で操作できる範囲を決めるロールです。ターゲットへの接続は「アクセスロール」で決めます。',
    'No admin roles defined': '管理権限ロールが定義されていません',
    // admin/config/ClientKeyModal.svelte
    'Add a key by': '鍵の追加方法',
    'Pasting a private key': '秘密鍵を貼り付ける',
    'Referencing a secret in Vault / OpenBao':
        'Vault / OpenBao のシークレットを参照する',
    'Private key (OpenSSH or PKCS#8 PEM, no passphrase)':
        '秘密鍵（OpenSSH または PKCS#8 PEM、パスフレーズなし）',
    'Offer to targets by default if no specific key is selected':
        '特定の鍵が選択されていない場合、デフォルトでターゲットに提示する',
    // admin/config/Config.svelte
    Authentication: '認証',
    Recordings: '録画',
    'Session approvals': 'セッションの承認',
    Cryptography: '暗号',
    'Login protection': 'ログイン保護',
    Network: 'ネットワーク',
    'Secret backends': 'シークレットバックエンド',
    'Masked secrets': 'マスクするシークレット',
    'Recording encryption': '録画の暗号化',
    'LDAP servers': 'LDAP サーバー',
    // admin/config/CreateAdminRole.svelte
    'create admin role': '管理権限ロールを作成',
    // admin/config/CreateRole.svelte
    'add a role': 'ロールを追加',
    'Create role': 'ロールを作成',
    // admin/config/CreateUser.svelte
    'You have no permission to create users.':
        'ユーザーを作成する権限がありません。',
    'add a user': 'ユーザーを追加',
    'Add a second, non-admin user that can only access targets you have defined and not this admin interface':
        '定義済みのターゲットにのみアクセスでき、この管理画面にはアクセスできない、管理者以外のユーザーを追加します',
    Username: 'ユーザー名',
    'Create user': 'ユーザーを作成',
    // admin/config/GenerateClientKeyModal.svelte
    Type: '種類',
    'ML-DSA-44 + Ed25519 (post-quantum)': 'ML-DSA-44 + Ed25519（耐量子）',
    // admin/config/GitopsSchema.svelte
    'gitops config format': 'GitOps 設定ファイルの形式',
    'GitOps settings': 'GitOps 設定',
    'A config file holds one or more YAML documents, one resource each. Select a resource kind to see its fields.':
        '設定ファイルには 1 つ以上の YAML ドキュメントが含まれ、それぞれが 1 つのリソースを表します。リソースの種類を選択すると、そのフィールドが表示されます。',
    // admin/config/GitopsSettings.svelte
    'gitops settings': 'GitOps 設定',
    'Sync status & history': '同期の状態と履歴',
    'You have no permission to manage GitOps.':
        'GitOps を管理する権限がありません。',
    'Configuration source': '設定の取得元',
    'None (API submission only)': 'なし（API 経由の送信のみ）',
    'Git repository': 'Git リポジトリ',
    'Local directory': 'ローカルディレクトリ',
    Path: 'パス',
    'Must be mounted on every node':
        'すべてのノードにマウントされている必要があります',
    'Branch, tag or commit': 'ブランチ、タグ、またはコミット',
    'Path within the repository': 'リポジトリ内のパス',
    'Repository root': 'リポジトリのルート',
    Optional: '任意',
    'Password or token': 'パスワードまたはトークン',
    'A password or token is stored; leave empty to keep it':
        'パスワードまたはトークンが保存されています。変更しない場合は空欄のままにしてください',
    'The stored password or token belongs to {0} and will be dropped; enter one for the new URL':
        '保存されているパスワードまたはトークンは {0} 用のため破棄されます。新しい URL 用のものを入力してください',
    'GitOps Documentation': 'GitOps ドキュメント',
    'Config submission API': '設定送信 API',
    'Config file schema': '設定ファイルのスキーマ',
    Options: 'オプション',
    'Delete objects that are no longer present in the config':
        '設定に存在しなくなったオブジェクトを削除する',
    'Automatic sync': '自動同期',
    'Sync once when Warpgate starts': 'Warpgate の起動時に 1 回同期する',
    'Sync every': '同期間隔',
    'For added safety, if more than half of the managed objects are deleted in the config, a manual sync will be required':
        '安全のため、管理対象オブジェクトの半数以上が設定から削除された場合は手動での同期が必要になります',
    'Webhook URL': 'Webhook URL',
    'Webhook secret': 'Webhook シークレット',
    Clear: 'クリア',
    'Supports GitHub, Gitea, Forgejo, GitLab and Bitbucket. For Azure DevOps, use Basic authentication with any username and this secret as the password.':
        'GitHub、Gitea、Forgejo、GitLab、Bitbucket に対応しています。Azure DevOps では、任意のユーザー名と、パスワードとしてこのシークレットを指定した Basic 認証を使用してください。',
    'Export unmanaged': '管理外をエクスポート',
    'Copy the secret before saving':
        '保存する前にシークレットをコピーしてください。',
    'The export contains the credentials of every unmanaged target and SSH client key in plain text unless encryption at rest is on. Download it?':
        'エクスポートには、管理外のすべてのターゲットと SSH クライアント鍵の認証情報が含まれます。保存時の暗号化が無効なら平文です。ダウンロードしますか？',
    // admin/config/GitopsSourceCheck.svelte
    Fetched: '取得済み',
    'from {0}:': '（{0}）：',
    '{0} pending changes.': '保留中の変更が {0} 件あります。',
    'Review and sync': '確認して同期',
    'nothing to apply.': '適用する変更はありません。',
    // admin/config/Manage.svelte
    Targets: 'ターゲット',
    'Target groups': 'ターゲットグループ',
    Users: 'ユーザー',
    Agents: 'エージェント',
    'Access roles': 'アクセスロール',
    'Admin roles': '管理権限ロール',
    Tickets: 'チケット',
    'SSH keys': 'SSH 鍵',
    Policies: 'ポリシー',
    // admin/config/Policies.svelte
    policies: 'ポリシー',
    'You have no permission to edit global parameters.':
        'グローバルパラメーターを編集する権限がありません。',
    'Default auth policy for new users': '新規ユーザーのデフォルト認証ポリシー',
    // admin/config/ReplaceKeyFlow.svelte
    Done: '完了',
    'Replace key': '鍵を入れ替える',
    'The target now uses the new key.':
        'ターゲットは新しい鍵を使うようになりました。',
    'The old key was deleted from Warpgate.':
        '古い鍵は Warpgate から削除しました。',
    'The old key is a shared key, so it stays in Warpgate for the other targets.':
        '古い鍵は共通の鍵なので、ほかのターゲットのために Warpgate に残します。',
    'The old key stays in Warpgate because other targets still use it: {0}':
        '古い鍵はほかのターゲットがまだ使っているため、Warpgate に残します：{0}',
    'The old key is managed by a provider, so it stays in Warpgate.':
        '古い鍵はプロバイダーが管理しているため、Warpgate に残します。',
    'Now remove the old public key from this target.':
        '次に、このターゲットから古い公開鍵を削除してください。',
    'Public key location:': '公開鍵の場所：',
    'Old public key': '古い公開鍵',
    'A new key was made. The target still uses the old key.':
        '新しい鍵を作りました。ターゲットはまだ古い鍵を使っています。',
    'Add the new public key on the target by hand, next to the old one.':
        '新しい公開鍵を、古い公開鍵を残したまま、ターゲットに手作業で追加してください。',
    'No public key location is recorded for this target.':
        'このターゲットには公開鍵の場所が記録されていません。',
    'Test the connection with the new key.': '新しい鍵で接続を試してください。',
    'After a successful test, switch the target to the new key.':
        '接続に成功したら、ターゲットを新しい鍵に切り替えてください。',
    'New public key': '新しい公開鍵',
    'The target accepted the new key.':
        'ターゲットは新しい鍵を受け入れました。',
    'The target did not accept the new key: {0}':
        'ターゲットは新しい鍵を受け入れませんでした：{0}',
    'Switch to the new key': '新しい鍵に切り替える',
    'Cancelling deletes the new key. The target keeps its old key.':
        'キャンセルすると新しい鍵は削除され、ターゲットは古い鍵のままです。',
    'Switching needs the permissions to edit and delete SSH keys.':
        '切り替えには SSH 鍵の編集と削除の権限が要ります。',
    // admin/config/SSHKeys.svelte
    Generate: '作成',
    Import: 'インポート',
    "These are Warpgate's internal SSH private keys that it uses to connect to SSH targets. You can import your existing private keys if needed.":
        'これらは Warpgate が SSH ターゲットへの接続に使用する内部の SSH 秘密鍵です。必要に応じて既存の秘密鍵をインポートできます。',
    Shared: '共通',
    'Copy public key': '公開鍵をコピー',
    Unused: '未使用',
    "Offered to every target that has no key of its own. Add one of them to the target's authorized_keys file.":
        '専用の鍵を持たないすべてのターゲットに提示されます。いずれかをターゲットの authorized_keys ファイルに追加してください。',
    'Targets that use these keys': 'これらの鍵を使用するターゲット',
    'Create a key for this target': 'この接続先専用の鍵を作る',
    'Open target settings': 'ターゲットの設定を開く',
    'This key is also used by: {0}':
        'この鍵は次のターゲットでも使用されています：{0}',
    "Add this public key to the target's authorized_keys file.":
        'この公開鍵をターゲットの authorized_keys ファイルに追加してください。',
    'No target uses this key.': 'この鍵を使用しているターゲットはありません。',
    'Delete key {0}?': '鍵 {0} を削除しますか？',
    'The target accepted this key.': 'ターゲットはこの鍵を受け入れました。',
    'The target did not accept this key: {0}':
        'ターゲットはこの鍵を受け入れませんでした：{0}',
    'Private key will be loaded from the secret backend on use':
        '秘密鍵は使用時にシークレットバックエンドから読み込まれます',
    Edit: '編集',
    Delete: '削除',
    'Public key': '公開鍵',
    'Known hosts: {0}': '既知のホスト：{0}',
    'No known hosts': '既知のホストなし',
    // admin/config/Tickets.svelte
    tickets: 'チケット',
    'Tickets issued by earlier versions. New tickets cannot be created: grant a role until a set time instead.':
        '以前の版で発行したチケットです。新しいチケットは作成できません。代わりに期限付きでロールを付与してください。',
    'If enabled in': 'ユーザー自身によるチケットの申請は、',
    ', users can also request tickets themselves.':
        'で有効にすると利用できます。',
    '{0} pending request{1} awaiting action in':
        '対応待ちの申請が {0} 件あります：',
    'Status → Requests': 'ステータス → 申請',
    'Active tickets': '有効なチケット',
    'Access to {0} as {1}': '{1} として {0} にアクセス',
    'self-service': 'セルフサービス',
    'Until {0}': '{0} まで',
    'Uses left: {0}': '残り使用回数：{0}',
    'Used up': '使用済み',
    'No active tickets': '有効なチケットはありません',
    'Tickets are secret keys that allow access to one specific target without any additional authentication':
        'チケットは、追加の認証なしで特定の 1 つのターゲットにアクセスできるようにするシークレットキーです',
    'Request history': '申請履歴',
    All: 'すべて',
    Approved: '承認済み',
    Denied: '却下',
    'Duration: {0}': '期間：{0}',
    '{0} by {1}': '{0}（{1}）',
    'Approved for an access configuration change':
        'アクセス設定の変更として承認済み',
    'Awaiting user activation': 'ユーザーによる有効化待ち',
    'Reason: {0}': '理由：{0}',
    'No matching requests': '該当する申請はありません',
    'No request history': '申請履歴はありません',
    'Resolved ticket requests will appear here':
        '処理済みのチケット申請がここに表示されます',
    Cancelled: '取り消し済み',
    'Approval cancelled by {0}': '{0} が承認を取り消しました',
    'an administrator': '管理者',
    '· The role stays in force another way.':
        '· ロールは別の付与によって引き続き有効です。',
    // admin/config/agents/Agent.svelte
    Agent: 'エージェント',
    'SSH key alone, no second factor, no web sign-in, no admin roles':
        'SSH 鍵だけでログイン、2 つ目の要素なし、Web ログイン不可、管理権限ロールなし',
    General: '一般',
    'Allowed source networks': '許可する送信元ネットワーク',
    'for example 100.64.0.0/10': '例：100.64.0.0/10',
    'Applies to SSH logins and the agent API. Leave empty for no restriction.':
        'SSH ログインとエージェント API に適用されます。制限しない場合は空欄のままにしてください。',
    'Delete agent': 'エージェントを削除',
    'The agent logs in to the targets of these roles with its SSH key.':
        'エージェントは SSH 鍵で、これらのロールのターゲットにログインします。',
    "Make the key pair on the agent's machine with": 'エージェントのマシンで',
    'and paste only the public key here.':
        'を使って鍵ペアを作り、ここには公開鍵だけを貼り付けてください。',
    'Key label': '鍵のラベル',
    'Add SSH key': 'SSH 鍵を追加',
    'Delete SSH key "{0}"? The agent can no longer log in with it.':
        'SSH 鍵「{0}」を削除しますか？エージェントはこの鍵でログインできなくなります。',
    'API credentials': 'API 認証情報',
    'For the agent API only (requests and reports). They do not log in over SSH.':
        'エージェント API（申請と報告）専用です。SSH のログインには使えません。',
    'Copy this credential now. It is shown only once and cannot be recovered.':
        'この認証情報を今すぐコピーしてください。表示されるのは一度だけで、復元することはできません。',
    Expires: '有効期限',
    'Last used': '最終使用',
    Sources: '送信元',
    expired: '期限切れ',
    never: 'なし',
    any: 'すべて',
    Revoke: '失効',
    'New credential': '新しい認証情報',
    'At most two usable credentials at a time, so you can rotate: create the new one, switch the agent, revoke the old one.':
        '使用できる認証情報は同時に 2 つまで持てるため、ローテーションできます。新しい認証情報を作成し、エージェントを切り替えてから、古い認証情報を失効させてください。',
    'Expires after': '有効期間',
    'Source networks for this credential': 'この認証情報の送信元ネットワーク',
    'Create credential': '認証情報を作成',
    'Delete agent "{0}"? Its credentials stop working and its sessions are closed.':
        'エージェント「{0}」を削除しますか？認証情報は使用できなくなり、セッションは閉じられます。',
    'Revoke credential "{0}"? Anything still using it stops working immediately.':
        '認証情報「{0}」を失効させますか？この認証情報を使用しているものはすべて直ちに動作しなくなります。',
    // admin/config/agents/Agents.svelte
    agents: 'エージェント',
    'Add an agent': 'エージェントを追加',
    'Agents are non-human identities. They log in over SSH with their own key to the targets of their access roles. They cannot sign in to this interface or hold admin roles.':
        'エージェントは人間以外の ID です。自分の鍵で SSH にログインし、アクセスロールのターゲットに接続します。この画面にログインしたり、管理権限ロールを持ったりすることはできません。',
    used: '最終使用',
    'never used': '未使用',
    '{0} live credential{1}': '有効な認証情報 {0} 件',
    // admin/config/agents/CreateAgent.svelte
    'You have no permission to create agents.':
        'エージェントを作成する権限がありません。',
    'add an agent': 'エージェントを追加',
    'followed by lowercase letters, digits and hyphens.':
        'に続けて英小文字、数字、ハイフンを指定します。',
    'Create agent': 'エージェントを作成',
    // admin/config/discord/DiscordLinks.svelte
    discord: 'Discord',
    "Link a person's Discord account to their Warpgate user. Only linked accounts can decide requests, approve logins and cancel approvals from Discord, with the linked user's permissions. People cannot link themselves.":
        '個人の Discord アカウントを Warpgate ユーザーに紐付けます。Discord から申請の決定、ログインの承認、承認の取り消しができるのは紐付けられたアカウントのみで、紐付けられたユーザーの権限の範囲内に限られます。自分自身で紐付けることはできません。',
    'You have no permission to manage Discord links.':
        'Discord の紐付けを管理する権限がありません。',
    'Discord user ID (numeric)': 'Discord ユーザー ID（数値）',
    'Discord user ID': 'Discord ユーザー ID',
    'Warpgate user': 'Warpgate ユーザー',
    'Warpgate user…': 'Warpgate ユーザー…',
    Link: '紐付け',
    linked: '紐付け済み',
    Unlink: '紐付けを解除',
    'No Discord accounts are linked.':
        '紐付けられた Discord アカウントはありません。',
    'Unlink the Discord account of {0}?':
        '{0} の Discord アカウントの紐付けを解除しますか？',
    // admin/config/slack/SlackLinks.svelte
    slack: 'Slack',
    'You have no permission to manage Slack links.':
        'Slack の紐付けを管理する権限がありません。',
    'Slack workspace ID (T…)': 'Slack ワークスペース ID（T…）',
    'Slack workspace ID': 'Slack ワークスペース ID',
    'Slack user ID (U…)': 'Slack ユーザー ID（U…）',
    'Slack user ID': 'Slack ユーザー ID',
    'No Slack accounts are linked.':
        '紐付けられた Slack アカウントはありません。',
    'Unlink the Slack account of {0}?':
        '{0} の Slack アカウントの紐付けを解除しますか？',
    // admin/config/chat/ChatSettings.svelte
    Running: '動作中',
    'Running: {0}': '動作中：{0}',
    'Not running: {0}': '停止中：{0}',
    'Posts given up (last 7 days): {0}':
        '送信を打ち切った投稿（直近 7 日間）：{0} 件',
    // admin/lib/BackgroundTaskStopped.svelte
    'Stopped by an unexpected error at {0}.':
        '予期しないエラーにより {0} に停止しました。',
    'Look at the log for the cause, then start it again.':
        'ログで原因を確認してから再開してください。',
    'Start again': '再開',
    'Saved here': '保存済み',
    'Use file': '設定ファイルに戻す',
    'From file': '設定ファイル',
    'From environment variable': '環境変数',
    'Not set': '未設定',
    // admin/config/discord/DiscordSettings.svelte
    'discord settings': 'Discord 設定',
    'Discord settings': 'Discord 設定',
    'You have no permission to change Discord settings.':
        'Discord の設定を変更する権限がありません。',
    Language: '言語',
    'Approvals channel ID': '承認用チャンネル ID',
    'Alerts channel ID': 'アラート用チャンネル ID',
    'Periodic checks channel ID': '定期チェック用チャンネル ID',
    'Vulnerabilities channel ID': '脆弱性用チャンネル ID',
    'Work logs channel ID': '作業ログ用チャンネル ID',
    'Post alerts': 'アラートを投稿',
    'Post periodic checks': '定期チェックを投稿',
    'Post vulnerabilities': '脆弱性を投稿',
    'Post work logs': '作業ログを投稿',
    'Alert events': 'アラートにするイベント',
    'Record thread comments': 'スレッドの発言を記録',
    'Admin interface URL': '管理画面の URL',
    'Bot token': 'ボットトークン',
    // admin/config/slack/SlackSettings.svelte
    'slack settings': 'Slack 設定',
    'Slack settings': 'Slack 設定',
    'You have no permission to change Slack settings.':
        'Slack の設定を変更する権限がありません。',
    'Workspace ID': 'ワークスペース ID',
    'Post login approvals': 'ログインの承認を投稿',
    'Login approvals channel ID': 'ログイン承認用チャンネル ID',
    Proxy: 'プロキシ',
    'App-level token': 'アプリレベルトークン',
    // admin/config/ldap/CreateLdapServer.svelte
    'add an LDAP server': 'LDAP サーバーを追加',
    'Discovered Base DNs:': '検出されたベース DN：',
    'Test connection': '接続を試す',
    // admin/config/ldap/LdapConnectionFields.svelte
    Host: 'ホスト',
    Port: 'ポート',
    'Bind username / DN': 'バインドユーザー名 / DN',
    'Bind password': 'バインドパスワード',
    'User query filter': 'ユーザー検索フィルター',
    'LDAP attribute to read usernames from': 'ユーザー名を読み取る LDAP 属性',
    'LDAP attribute to read SSH keys from': 'SSH 鍵を読み取る LDAP 属性',
    'LDAP object UUID attribute': 'LDAP オブジェクトの UUID 属性',
    'Automatic (objectGUID / entryUUID)': '自動（objectGUID / entryUUID）',
    // admin/config/ldap/LdapServer.svelte
    'LDAP server': 'LDAP サーバー',
    'Keep current password': '現在のパスワードを維持',
    'Base DNs (discovered)': 'ベース DN（検出済み）',
    'Auto-link SSO users': 'SSO ユーザーを自動で紐付け',
    'Automatically link SSO users to their LDAP accounts when they log in':
        'SSO ユーザーのログイン時に LDAP アカウントへ自動的に紐付ける',
    'Test Connection': '接続テスト',
    'Import users': 'ユーザーをインポート',
    'Are you sure you want to delete this LDAP server?':
        'この LDAP サーバーを削除してもよろしいですか？',
    // admin/config/ldap/LdapServers.svelte
    'Add LDAP Server': 'LDAP サーバーを追加',
    'Currently, LDAP can only be used to import users and their SSH keys. Warpgate will automatically sync the public keys of Warpgate users that are linked to LDAP users.':
        '現在、LDAP はユーザーとその SSH 鍵のインポートにのみ使用できます。LDAP ユーザーに紐付けられた Warpgate ユーザーの公開鍵は自動的に同期されます。',
    'You have no permission to manage LDAP servers.':
        'LDAP サーバーを管理する権限がありません。',
    'No LDAP servers configured': 'LDAP サーバーが設定されていません',
    "Connecting to LDAP lets you synchronize users' SSH keys from it":
        'LDAP に接続すると、LDAP からユーザーの SSH 鍵を同期できます',
    // admin/config/ldap/LdapUserBrowser.svelte
    '(filtered from {0})': '（全 {0} 件から絞り込み）',
    'Load Users from LDAP': 'LDAP からユーザーを読み込み',
    'Search users...': 'ユーザーを検索...',
    '{0} users {1}': '{0} 人のユーザー {1}',
    'Import {0} selected': '選択した {0} 件をインポート',
    'Select user': 'ユーザーを選択',
    'DN: {0}': 'DN：{0}',
    // admin/config/parameters/Auth.svelte
    authentication: '認証',
    'Allow users to manage their own credentials':
        'ユーザーによる自身の認証情報の管理を許可',
    'Password policy': 'パスワードポリシー',
    'Minimum length (0 = no requirement)': '最小文字数（0 = 制限なし）',
    'Require uppercase letter': '英大文字を必須にする',
    'Require lowercase letter': '英小文字を必須にする',
    'Require digit': '数字を必須にする',
    'Require special character': '記号を必須にする',
    Login: 'ログイン',
    'Password login': 'パスワードログイン',
    Enabled: '有効',
    'Minimized (hidden behind a link)': '最小化（リンクの後ろに隠す）',
    'Disabled (SSO only)': '無効（SSO のみ）',
    'Minimized hides the username and password fields behind a link, with the focus on the SSO buttons. Disabled removes password login entirely and the server rejects password attempts — make sure all users can sign in via SSO first.':
        '最小化すると、ユーザー名とパスワードの入力欄がリンクの後ろに隠れ、SSO ボタンにフォーカスが置かれます。無効にするとパスワードログインが完全に削除され、サーバーはパスワードでのログイン試行を拒否します。先にすべてのユーザーが SSO でログインできることを確認してください。',
    'Require re-authentication after (blank = never)':
        '再認証を要求するまでの時間（空欄 = なし）',
    "Forces users to sign in again once before accessing Web SSH or creating tickets if at least this much time has passed since they've logged in. Native SSH/database sessions are unaffected.":
        'ログインからこの時間以上経過している場合、Web SSH へのアクセスやチケットの作成の前に、ユーザーにもう一度ログインを求めます。ネイティブの SSH／データベースセッションには影響しません。',
    'Login age limit for browser approval':
        'ブラウザー承認に必要なログインの新しさ',
    'Users can approve their own logins in the browser only this soon after signing in to the web UI; otherwise they sign in again first. Rejecting is always possible. 1 minute to 1 day.':
        'ユーザーがブラウザーで自分のログインを承認できるのは、Web UI にログインしてからこの時間内だけです。過ぎていれば、先にログインし直します。拒否はいつでもできます。1 分〜1 日。',
    'MFA enforcement': '多要素認証の強制',
    Off: 'オフ',
    'Enroll (users must set up an OTP when they log in on the web)':
        '登録（ユーザーは Web でのログイン時に OTP を設定する必要があります）',
    'Require (prevent any logins without a second factor)':
        '必須（2 要素目のないログインをすべて拒否）',
    'Exempt SSO users from MFA enforcement':
        'SSO ユーザーを多要素認証の強制から除外',
    'Enable if you already enforce MFA at your SSO provider':
        'SSO プロバイダー側で既に多要素認証を強制している場合に有効にしてください',
    'Login banner': 'ログインバナー',
    'Optional message shown to users when they connect to a target: during SSH authentication, as a modal in the UI and proxied HTTP targets, on the RDP/VNC hold screen and as a PostgreSQL connection notice.':
        'ユーザーがターゲットに接続するときに表示する任意のメッセージです。SSH 認証中、UI およびプロキシされた HTTP ターゲットではモーダルとして、RDP/VNC では待機画面に、PostgreSQL では接続時の通知として表示されます。',
    'Role requests': 'ロールの申請',
    'Allow users and agents to request roles':
        'ユーザーとエージェントによるロールの申請を許可',
    'A request asks for a role the requester does not hold, for a limited time. Approving it grants the role until the time is up; sessions that need it then end.':
        '申請では、申請者が持っていないロールを期間を限って求めます。承認するとその期間だけロールが付与され、期間が過ぎるとそのロールを必要とするセッションは終了します。',
    'Max request duration (blank = set per role)':
        '申請の最大期間（空欄 = ロールごとに設定）',
    "Applies to every role, with the role's own maximum. With neither, a request must name its duration.":
        'すべてのロールに適用され、ロールごとの最大期間も適用されます。どちらもない場合、申請には期間の指定が必要です。',
    'Roles that can be requested': '申請できるロール',
    'Saved per role, apart from this form. Changing it needs the permission to assign roles.':
        'ロールごとに、このフォームとは別に保存されます。変更にはロールを割り当てる権限が必要です。',
    'Max duration (blank = global maximum)':
        '最大期間（空欄 = 全体の最大期間）',
    'Who may request it': '申請できる人',
    Anyone: '誰でも',
    'Holders of {0}': '{0} の保持者',
    'No roles': 'ロールがありません',
    'Require description on ticket requests':
        'チケット申請時に説明を必須にする',
    Limits: '制限',
    'Default ticket duration (blank = none)':
        'チケットのデフォルトの期間（空欄 = なし）',
    'Prefilled in the request form. Capped by the max duration.':
        '申請フォームの初期値です。最大期間を超える場合は最大期間になります。',
    'Expired: not decided in time': '期限切れ：期限内に判断されませんでした',
    'Pending requests expire after (blank = never)':
        '保留中の申請の有効期限（空欄 = なし）',
    'Requests not decided by then are denied automatically. At least 1 minute.':
        'それまでに承認・却下されなかった申請は自動で却下されます。1 分以上で指定します。',
    'API tokens': 'API トークン',
    'Maximum API token duration (blank = unlimited)':
        'API トークンの最大期間（空欄 = 無制限）',
    // admin/config/parameters/* and others
    Change: '変更',
    // admin/config/parameters/LoginProtection.svelte
    'login protection': 'ログイン保護',
    'Brute-force protection': 'ブルートフォース対策',
    'Enable brute-force protection': 'ブルートフォース対策を有効にする',
    'Unauthenticated connections': '未認証の接続',
    'Max. each protocol': 'プロトコルごとの上限',
    'Max. per source IP': '送信元 IP ごとの上限',
    'Max. time to authenticate': '認証までの最長時間',
    'Applies to native protocol listeners. Once maximum unauthenticated connections are reached, oldest unauthenticated connection is closed. Once maximum per IP is reached, new connections are refused.':
        'ネイティブプロトコルのリスナーに適用します。未認証の接続が上限に達すると、最も古い未認証の接続を閉じます。IP ごとの上限に達すると、新しい接続を拒否します。',
    'Rate-limits IPs and locks accounts after repeated failed logins. When disabled, all settings below are preserved but not enforced.':
        'ログインの失敗が繰り返された場合に、IP のレート制限とアカウントのロックを行います。無効にしても以下の設定は保持されますが、適用されません。',
    'IP rate-limit': 'IP レート制限',
    'Max failures before IP block': 'IP をブロックするまでの最大失敗回数',
    'Failure window': '失敗の集計期間',
    'Initial block': '初回のブロック期間',
    'Backoff multiplier': 'バックオフ倍率',
    'Max block': '最大ブロック期間',
    'Cooldown reset': 'クールダウン期間',
    'Each block is': '各ブロックの期間は',
    'multiplier × the previous block duration': '直前のブロック期間 × 倍率',
    ', capped at the maximum. The repeat count resets only after the cooldown period of':
        'で、最大値が上限です。繰り返し回数がリセットされるのは、',
    clean: '失敗のない',
    'activity — not when a block expires.':
        '状態がクールダウン期間続いた場合のみです。ブロックの期限が切れてもリセットされません。',
    'User lockout': 'ユーザーのロックアウト',
    'Max failures before lockout': 'ロックアウトまでの最大失敗回数',
    'Auto-unlock after timeout': '一定時間後に自動でロック解除',
    'Auto-unlock delay': '自動ロック解除までの時間',
    'Lockout protection': 'ロックアウト保護',
    'Exempt admins from lockout': '管理者をロックアウトの対象外にする',
    'Recommended: keeps an attacker from locking out an admin account by spamming its username. IP blocking still applies to everyone.':
        '推奨：攻撃者が管理者のユーザー名を繰り返し送信して管理者アカウントをロックアウトするのを防ぎます。IP のブロックは全員に適用されます。',
    'Data retention': 'データの保持',
    'Keep records for': '記録の保持期間',
    'Manage active blocks & lockouts on the': '有効なブロックとロックアウトは',
    'page.': 'ページで管理できます。',
    // admin/config/parameters/Network.svelte
    network: 'ネットワーク',
    'Global bandwidth limit': '全体の帯域幅制限',
    // admin/config/parameters/Recordings.svelte
    'Playback is always streamed by Warpgate since post-quantum enforcement is currently active for HTTP or recording storage and Warpgate cannot guarantee post-quantum key exchange via presigned URLs.':
        'HTTP または録画ストレージに耐量子が強制されているため、再生は常に Warpgate を経由します。署名付き URL では耐量子鍵交換を保証できません。',
    'New recordings are encrypted.': '新しい録画は暗号化します。',
    'Recordings are not encrypted.': '録画は暗号化していません。',
    recordings: '録画',
    'Record sessions': 'セッションを録画',
    Storage: 'ストレージ',
    'Storage backend': 'ストレージバックエンド',
    'Local disk': 'ローカルディスク',
    'S3 / S3-compatible': 'S3 / S3 互換',
    'Changing the storage location applies to new recordings only, copy existing recordings to the new location manually.':
        '保存先の変更は新しい録画にのみ適用されます。既存の録画は手動で新しい保存先にコピーしてください。',
    'Recordings path': '録画の保存パス',
    Bucket: 'バケット',
    Region: 'リージョン',
    'Endpoint (blank = AWS)': 'エンドポイント（空欄 = AWS）',
    'Key prefix': 'キーのプレフィックス',
    'Path-style addressing': 'パス形式のアドレス指定',
    'Most S3-compatible services (e.g. MinIO, RustFS) require path-style addressing.':
        'ほとんどの S3 互換サービス（MinIO、RustFS など）では、パス形式のアドレス指定が必要です。',
    'Automatic (environment or role-based)':
        '自動（環境変数またはロールベース）',
    'Access key': 'アクセスキー',
    'Access key ID': 'アクセスキー ID',
    'Secret access key': 'シークレットアクセスキー',
    'Storage account': 'ストレージアカウント',
    Container: 'コンテナー',
    'Endpoint (blank = public Azure)':
        'エンドポイント（空欄 = パブリック Azure）',
    'Set this for sovereign clouds.':
        'ソブリンクラウドの場合に設定してください。',
    'Blob prefix': 'BLOB のプレフィックス',
    'Managed identity': 'マネージド ID',
    'Workload identity (AKS)': 'ワークロード ID (AKS)',
    'Service principal': 'サービスプリンシパル',
    'Azure CLI (development)': 'Azure CLI（開発用）',
    'A storage account key cannot be used: the Azure SDK authenticates with Entra ID only.':
        'ストレージアカウントキーは使用できません。Azure SDK は Entra ID でのみ認証します。',
    'Client ID (blank = system-assigned)':
        'クライアント ID（空欄 = システム割り当て）',
    'Set this only for a user-assigned identity.':
        'ユーザー割り当て ID の場合にのみ設定してください。',
    'Taken from the pod environment: AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_FEDERATED_TOKEN_FILE.':
        'Pod の環境変数 AZURE_TENANT_ID、AZURE_CLIENT_ID、AZURE_FEDERATED_TOKEN_FILE から取得します。',
    'Tenant ID': 'テナント ID',
    'Client ID': 'クライアント ID',
    'Client secret': 'クライアントシークレット',
    'Uses the Azure CLI sign-in of the user running Warpgate. For development only.':
        'Warpgate を実行しているユーザーの Azure CLI のサインイン情報を使用します。開発用途専用です。',
    'Local scratch directory': 'ローカルの一時ディレクトリ',
    "Recordings are buffered here before upload. Relative paths resolve against the config file's directory, which the Warpgate user must be able to write to.":
        '録画はアップロード前にここにバッファリングされます。相対パスは設定ファイルのディレクトリを基準に解決されます。Warpgate を実行するユーザーがこのディレクトリに書き込める必要があります。',
    'Serve recordings through Warpgate': '録画を Warpgate 経由で配信',
    'Playback is streamed by Warpgate, so the browser never needs to reach the storage directly. Works behind a private endpoint.':
        '再生は Warpgate がストリーミングするため、ブラウザーがストレージに直接アクセスする必要はありません。プライベートエンドポイントの背後でも動作します。',
    'Playback redirects the browser to a signed URL, which is cheaper but needs the storage to be reachable from the browser and to carry a CORS policy allowing this origin to issue GET requests with a Range header.':
        '再生時にブラウザーを署名付き URL にリダイレクトします。コストは低くなりますが、ブラウザーからストレージにアクセスできること、およびこのオリジンからの Range ヘッダー付き GET リクエストを許可する CORS ポリシーがストレージに設定されていることが必要です。',
    'Connection successful': '接続に成功しました',
    'Record remote desktop keyboard input':
        'リモートデスクトップのキーボード入力を録画',
    'Disable if recording passwords typed in by users in various applications is a security concern.':
        'ユーザーがさまざまなアプリケーションで入力したパスワードが録画されることがセキュリティ上の懸念となる場合は、無効にしてください。',
    'Record legacy SCP transfers': 'レガシー SCP 転送を録画',
    'Legacy SCP works over an exec channel and would be normally recorded like any other command. Disable to prevent SCP recordings from wasting storage space.':
        'レガシー SCP は exec チャネル上で動作するため、通常は他のコマンドと同様に録画されます。SCP の録画でストレージ容量が無駄に消費されるのを防ぐには、無効にしてください。',
    // admin/config/parameters/SessionApprovals.svelte
    'session approvals': 'セッションの承認',
    'User self-approvals': 'ユーザー自身による承認',
    'These are the approvals confirmed by the user themselves, triggered when the auth policy requires "in-browser approval", or the user has no other credentials.':
        'ユーザー自身が確認する承認です。認証ポリシーで「ブラウザー内での承認」が必須になっている場合や、ユーザーが他の認証情報を持っていない場合に発生します。',
    'Web approval cache period': 'Web 承認のキャッシュ期間',
    'After a user approves their own in-browser authentication request, remember the approval for this period and do not request it for new sessions by the same user to the same target from the same IP.':
        'ユーザーがブラウザー内で自身の認証リクエストを承認した後、この期間は承認を記憶し、同じユーザーが同じ IP から同じターゲットに新しいセッションを開始する際に承認を求めません。',
    'Blank = never cache approvals.': '空欄 = 承認をキャッシュしません。',
    'Admin approvals': '管理者による承認',
    'These are the just-in-time session approvals for targets where they are explicitly enabled':
        '明示的に有効にされたターゲットに対する、ジャストインタイムのセッション承認です',
    'Approval timeout': '承認のタイムアウト',
    'A session held for administrator approval is rejected if not approved within this time.':
        '管理者の承認待ちのセッションは、この時間内に承認されない場合に拒否されます。',
    'Blank = use the default 10 minute timeout.':
        '空欄 = デフォルトの 10 分のタイムアウトを使用します。',
    'Admin approval cache period': '管理者承認のキャッシュ期間',
    'After an administrator approves a session, remember the approval for this period and do not request it for new sessions by the same user to the same target from the same IP.':
        '管理者がセッションを承認した後、この期間は承認を記憶し、同じユーザーが同じ IP から同じターゲットに新しいセッションを開始する際に承認を求めません。',
    // admin/config/parameters/Ssh.svelte
    'Host keys': 'ホスト鍵',
    'Offer the ML-DSA-44 + Ed25519 (post-quantum) host key':
        'ML-DSA-44 + Ed25519（耐量子）のホスト鍵を提示',
    'If the ML-DSA key has not been previously enabled, clients that already trust Warpgate might report "unknown/changed host key" once you enable it. OpenSSH already knows to prefer the known key type and will handle this gracefully.':
        'ML-DSA 鍵を初めて有効にすると、Warpgate を信頼済みのクライアントが「unknown/changed host key」と報告することがあります。OpenSSH は既知の鍵の種類を優先するため、問題なく扱えます。',
    // admin/config/parameters/Cryptography.svelte
    cryptography: '暗号',
    'Post-quantum crypto enforcement': '耐量子暗号の強制',
    'Warpgate can enforce strict PQ-only cryptography separately in any of these directions:':
        'Warpgate は、次の方向ごとに PQ のみの暗号を強制できます：',
    // admin/config/parameters/PostQuantumPolicy.svelte
    'Clients → Warpgate': 'クライアント → Warpgate',
    'Warpgate → Targets': 'Warpgate → ターゲット',
    'Require post-quantum key exchange from {0} clients':
        '{0} クライアントに耐量子鍵交換を必須にする',
    'Require post-quantum key exchange to {0} targets':
        '{0} ターゲットへの耐量子鍵交換を必須にする',
    'When enabled, connections without post-quantum key exchange support are refused. VNC targets do not support PQ crypto. Connections that are already open stay open.':
        '有効にすると、耐量子鍵交換に対応しない接続を拒否します。VNC ターゲットは PQ 暗号に対応していません。開いている接続はそのまま続きます。',
    'SSH clients are not offered the post-quantum host key, so they still verify Warpgate by a classical signature. It is switched on under':
        'SSH クライアントには耐量子ホスト鍵を提示しないため、Warpgate の検証は従来の署名のままです。有効にするには',
    '> Host keys.': '> ホスト鍵 で切り替えます。',
    'This connection:': 'この接続：',
    '(post-quantum)': '（耐量子）',
    '(not post-quantum)': '（耐量子ではない）',
    "This connection's key exchange could not be determined. The HTTP client enforcement switch is disabled to prevent you from locking yourself out.":
        'この接続の鍵交換を判別できません。自分を締め出さないよう、HTTP クライアントの強制スイッチは無効にしています。',
    'Switching post-quantum enforcement for HTTP clients will lock you out.':
        'HTTP クライアントに耐量子を強制すると、この接続は締め出されます。',
    // admin/config/parameters/PostQuantumServices.svelte
    Service: 'サービス',
    'Warpgate → Service': 'Warpgate → サービス',
    'Require post-quantum key exchange to {0}':
        '{0} への耐量子鍵交換を必須にする',
    // admin/lib/PostQuantumOverride.svelte
    'Overridden by the': 'この設定は',
    'post-quantum policy': '耐量子ポリシー',
    'for {0} to always require a post-quantum key exchange.':
        'により上書きされ、{0} では常に耐量子鍵交換が必須です。',
    'Allowed authentication methods': '許可する認証方式',
    'Controls which authentication methods are offered to SSH clients. Disabling password authentication can help prevent brute-force attacks.':
        'SSH クライアントに提示する認証方式を指定します。パスワード認証を無効にすると、ブルートフォース攻撃の防止に役立ちます。',
    'Public key authentication': '公開鍵認証',
    'Password authentication': 'パスワード認証',
    'Keyboard-interactive authentication (OTP, 2FA prompts)':
        'キーボードインタラクティブ認証（OTP、2 要素認証のプロンプト）',
    'Target host keys': 'ターゲットのホスト鍵',
    'Unknown host key handling': '未知のホスト鍵の扱い',
    'Ask the user to trust the key': '鍵を信頼するかユーザーに確認',
    'Trust and remember the key': '鍵を信頼して記憶',
    'Refuse to connect': '接続を拒否',
    "Don't check host keys at all": 'ホスト鍵を一切確認しない',
    'Session limits': 'セッションの制限',
    'Session open timeout': 'セッション開始のタイムアウト',
    'From connection until target login. New connections only.':
        '接続からターゲットへのログイン完了までの時間です。新しい接続にのみ適用されます。',
    'Maximum session age': 'セッションの最長時間',
    'Counted from target login. New connections only.':
        'ターゲットへのログインから数えます。新しい接続にのみ適用されます。',
    'Log shell commands': 'シェルコマンドを記録',
    'Inferred from the terminal. New sessions only.':
        '端末の表示から推定します。新しいセッションにのみ適用されます。',
    // admin/config/parameters/Recordings.svelte (retention)
    Retention: '保存期間',
    'Log retention': 'ログの保存期間',
    'Older logs, ended sessions and their recordings are deleted at the next cleanup.':
        'これより古いログ、終了したセッションとその録画は、次回のクリーンアップで削除されます。',
    'Audit log retention': '監査ログの保存期間',
    'Older audit logs and requests are deleted at the next cleanup.':
        'これより古い監査ログと申請は、次回のクリーンアップで削除されます。',
    // admin/config/parameters/Agents.svelte
    'Maximum credential lifetime': '認証情報の最長有効期間',
    'New credentials only. Unlimited: expiry optional.':
        '新しい認証情報にのみ適用されます。無制限のときは有効期限は任意です。',
    'Report retention': 'レポートの保存期間',
    'Older reports are deleted at the next cleanup.':
        'これより古いレポートは、次回のクリーンアップで削除されます。',
    'Maximum reports per agent': 'エージェントあたりの最大レポート数',
    'New reports are refused at this number.':
        'この数に達すると新しいレポートは拒否されます。',
    // admin/config/parameters/OperationalSettings.svelte
    'e.g. 30m, 12h, 7d': '例：30m、12h、7d',
    'Not a duration. Example: 30m, 12h, 7d':
        '期間として読めません。例：30m、12h、7d',
    'Must be between {0} and {1}.': '{0} から {1} の範囲で指定してください。',
    // admin/config/parameters/operationalSettings.ts (durations in sentences)
    '{0}d': '{0}日',
    '{0}h': '{0}時間',
    '{0}m': '{0}分',
    '{0}s': '{0}秒',
    // admin/config/parameters/operationalSettings.ts (refused saves)
    'Unknown setting: {0}': '不明な設定です：{0}',
    '{0} is both saved and reset.':
        '{0} の保存と設定ファイルへの戻しは同時にできません。',
    '{0} cannot be unlimited.': '{0} は無制限にできません。',
    '{0}: not a duration. Example: 30m, 12h, 7d':
        '{0}：期間として読めません。例：30m、12h、7d',
    '{0} must be between {1} and {2}.':
        '{0} は {1} から {2} の範囲で指定してください。',
    '{0} must be a whole number.': '{0} は整数で指定してください。',
    '{0} must be on or off.': '{0} はオンかオフで指定してください。',
    '{0} cannot be unlimited while ssh.ticket_max_ttl is set in the configuration file.':
        '設定ファイルで ssh.ticket_max_ttl が設定されているため、{0} は無制限にできません。',
    '{0} must be at least {1} while ticket request approvals are in force.':
        '承認済みの申請が有効な間は、{0} を {1} 以上にしてください。',
    // admin/config/parameters/Ui.svelte
    'Custom logo': 'カスタムロゴ',
    'Web clients': 'Web クライアント',
    'Enable in-browser clients (SSH terminal, RDP/VNC desktop)':
        'ブラウザー内クライアントを有効にする（SSH ターミナル、RDP/VNC デスクトップ）',
    'Lets users open SSH, RDP and VNC targets directly in the browser from the portal. When off, only native-client connection instructions are shown.':
        'ポータルから SSH、RDP、VNC のターゲットをブラウザーで直接開けるようにします。オフの場合は、ネイティブクライアントの接続方法のみが表示されます。',
    'SSH target click action': 'SSH ターゲットのクリック時の動作',
    'Open web terminal': 'Web ターミナルを開く',
    'Show connection instructions': '接続方法を表示',
    Behavior: '動作',
    'Open targets in': 'ターゲットを開く場所',
    'New tab by default': 'デフォルトで新しいタブ',
    'Same tab by default': 'デフォルトで同じタブ',
    'Always a new tab': '常に新しいタブ',
    'Always the same tab': '常に同じタブ',
    'Show HTTP session menu': 'HTTP セッションメニューを表示',
    'Warpgate can inject a session menu into HTTP sessions, allowing users to log out or return back to the home page.':
        'Warpgate は HTTP セッションにセッションメニューを挿入し、ユーザーがログアウトしたりホームページに戻ったりできるようにします。',
    // admin/config/secret-backends/SecretBackendModal.svelte
    Address: 'アドレス',
    'Skip TLS certificate verification': 'TLS 証明書の検証をスキップ',
    Token: 'トークン',
    'Role ID': 'ロール ID',
    'Secret ID': 'シークレット ID',
    'Auth mount (default: approle)': '認証マウント（デフォルト：approle）',
    Role: 'ロール',
    'Auth mount (default: kubernetes)':
        '認証マウント（デフォルト：kubernetes）',
    'Namespace (optional)': '名前空間（任意）',
    'Allowed path prefixes, one per line (empty: any)':
        '許可するパスのプレフィックス（1 行に 1 つ、空欄 = すべて）',
    Use: 'KV シークレットには',
    'for KV secrets,': 'を、SSH 証明書の署名には',
    'for SSH certificate signing.': 'を使用します。',
    // admin/config/secret-backends/SecretBackends.svelte
    'secret backends': 'シークレットバックエンド',
    'Add a secret backend': 'シークレットバックエンドを追加',
    'You have no permission to manage secret backends.':
        'シークレットバックエンドを管理する権限がありません。',
    Unhealthy: '異常',
    Healthy: '正常',
    '· namespace {0}': '· 名前空間 {0}',
    'None yet': 'まだありません',
    'Secret backends let you reference passwords and private keys from Vault / OpenBao':
        'シークレットバックエンドを使うと、Vault / OpenBao に保存されたパスワードや秘密鍵を参照できます',
    'Delete this secret backend?':
        'このシークレットバックエンドを削除しますか？',
    // admin/config/masked-secrets/MaskedSecrets.svelte
    'No encryption key is in force: new values are stored unencrypted.':
        '暗号化の鍵が有効ではありません。新しい値は暗号化せずに保存されます。',
    'Values that cannot be decrypted, so not masked: {0}':
        '復号できないためマスクされていない値：{0} 件',
    'masked secrets': 'マスクするシークレット',
    'Add a masked secret': 'マスクするシークレットを追加',
    'Every occurrence of these values in SSH shell and exec output, recordings and logs is replaced with its replacement text, or [NAME] when it has none. Names and replacement texts are visible to anyone who sees the output. Values are never shown again.':
        'これらの値は、SSH のシェルと exec の出力、録画、ログに現れるたびに、置き換える文字（未設定なら [名前]）に置き換えられます。名前と置き換える文字は、出力を見る人全員に見えます。保存した値は二度と表示されません。',
    'Replacement (empty: [NAME])': '置き換える文字（空なら [名前]）',
    'You have no permission to manage masked secrets.':
        'マスクするシークレットを管理する権限がありません。',
    'Values (up to 5)': '値（5 個まで）',
    'Saved value {0}': '保存済みの値 {0}',
    'Value (at least 8 bytes)': '値（8 バイト以上）',
    'Move up': '上へ',
    'Move down': '下へ',
    'Add a value': '値を追加',
    'Keep or add at least one value.':
        '値を 1 つ以上残すか、追加してください。',
    'Register a password or token to keep it out of session output':
        'パスワードやトークンを登録すると、セッションの出力に表示されなくなります',
    'Delete this masked secret?': 'このマスクするシークレットを削除しますか？',
    // admin/config/recording-keys/RecordingKeys.svelte
    'recording encryption': '録画の暗号化',
    'New recordings are encrypted to these public keys. Warpgate cannot read them; download the files and decrypt them with your own key.':
        '新しい録画は、これらの公開鍵あてに暗号化します。Warpgate は録画を読めません。ファイルをダウンロードし、ご自身の鍵で復号してください。',
    'How it works': '仕組み',
    'You have no permission to manage recording encryption.':
        '録画の暗号化を管理する権限がありません。',
    key: '個の鍵',
    keys: '個の鍵',
    'New recordings are encrypted to {0} {1}.':
        '新しい録画は {0} {1}あてに暗号化します。',
    'Recordings are not encrypted: no key is registered.':
        '録画は暗号化していません：鍵が登録されていません。',
    'Recordings are not encrypted: encryption is off.':
        '録画は暗号化していません：暗号化が無効です。',
    'Encrypt new recordings': '新しい録画を暗号化する',
    'Stop encrypting new recordings?': '新しい録画の暗号化をやめますか？',
    Keys: '鍵',
    added: '追加',
    'Key type': '鍵の種類',
    'Public key (age1…)': '公開鍵（age1…）',
    'Add a key': '鍵を追加',
    'Remove the key "{0}"? Recordings encrypted to it stay readable only with its private key.':
        '鍵「{0}」を削除しますか？この鍵あてに暗号化した録画は、引き続きこの鍵の秘密鍵でだけ読めます。',
    // admin/config/target-groups/CreateTargetGroup.svelte
    'add a target group': 'ターゲットグループを追加',
    Color: '色',
    'Optional theme color for visual organization':
        '見分けやすくするための任意のテーマカラー',
    None: 'なし',
    // admin/config/target-groups/TargetGroup.svelte
    'Target group': 'ターゲットグループ',
    'Optional Bootstrap theme color for visual organization':
        '見分けやすくするための任意の Bootstrap テーマカラー',
    'Delete target group "{0}"?': 'ターゲットグループ「{0}」を削除しますか？',
    // admin/config/target-groups/TargetGroups.svelte
    'target groups': 'ターゲットグループ',
    'Add a group': 'グループを追加',
    'Target groups are for visual organization only.':
        'ターゲットグループは表示上の整理のためだけに使われます。',
    'No target groups yet': 'ターゲットグループはまだありません',
    'Target groups help organize your targets for easier management':
        'ターゲットグループを使うと、ターゲットを整理して管理しやすくなります',
    // admin/config/targets/ChooseTargetKind.svelte
    'add a target': 'ターゲットを追加',
    'Choose the type of the service on your network that you want to expose through Warpgate':
        'Warpgate 経由で公開する、ネットワーク上のサービスの種類を選択してください',
    Experimental: '実験的',
    'Expose access to shell, SFTP and port forwarding':
        'シェル、SFTP、ポートフォワーディングへのアクセスを公開します',
    'Warpgate will act as a reverse proxy':
        'Warpgate がリバースプロキシとして動作します',
    'Expose access to a database server':
        'データベースサーバーへのアクセスを公開します',
    'Expose Kubernetes API protocol for tools like kubectl':
        'kubectl などのツール向けに Kubernetes API プロトコルを公開します',
    'Access a remote desktop in the browser':
        'ブラウザーでリモートデスクトップにアクセスします',
    'Access a Windows remote desktop in the browser':
        'ブラウザーで Windows リモートデスクトップにアクセスします',
    // admin/config/targets/CreateTarget.svelte
    'Key to use': '使う鍵',
    'Generate (a new key for this target only)':
        '自動生成（この接続先専用の鍵を新しく作る）',
    "The target was created. Add this public key to the target's authorized_keys file.":
        'ターゲットを作成しました。この公開鍵をターゲットの authorized_keys ファイルに追加してください。',
    'You have no permission to manage targets.':
        'ターゲットを管理する権限がありません。',
    'Your users will see this name': 'この名前がユーザーに表示されます',
    Group: 'グループ',
    'No group': 'グループなし',
    'Create target': 'ターゲットを作成',
    // admin/config/targets/Target.svelte
    'Protocol documentation': 'プロトコルのドキュメント',
    'Access instructions': 'アクセス方法',
    'Select a user': 'ユーザーを選択',
    'MySQL target': 'MySQL ターゲット',
    'PostgreSQL target': 'PostgreSQL ターゲット',
    'SSH target': 'SSH ターゲット',
    'HTTP target': 'HTTP ターゲット',
    'Kubernetes target': 'Kubernetes ターゲット',
    Connection: '接続',
    'Target URL': 'ターゲット URL',
    'Domain binding': 'ドメインバインディング',
    'Bind to a domain': 'バインドするドメイン',
    "lets you hard-link a subdomain of Warpgate's host to this target.":
        'を使うと、Warpgate のホストのサブドメインをこのターゲットに固定で割り当てられます。',
    'Domain binding requires either the': 'ドメインバインディングを使うには、',
    'option to be set, or a usable': 'オプションを設定するか、使用可能な',
    'header.': 'ヘッダーが必要です。',
    "Unless you fully trust this target, you should use domain binding. It protects you from untrusted JavaScript sending API requests to Warpgate's own API on the same HTTP origin.":
        'このターゲットを完全に信頼できる場合を除き、ドメインバインディングを使用してください。同じ HTTP オリジン上の信頼できない JavaScript が Warpgate 自体の API にリクエストを送信するのを防げます。',
    Headers: 'ヘッダー',
    'Additional headers': '追加のヘッダー',
    'Target host': 'ターゲットのホスト',
    'Target port': 'ターゲットのポート',
    'Authenticate using': '認証方法',
    Password: 'パスワード',
    'IAM Role': 'IAM ロール',
    Roles: 'ロール',
    'Allow access for roles': 'アクセスを許可するロール',
    'Decide which users can access this target. Each role can correspond to multiple users. Tick':
        'このターゲットにアクセスできるユーザーを決めます。各ロールは複数のユーザーに対応できます。自分にアクセス権を付与するには、ここで',
    'here to give yourself access.': 'にチェックを入れてください。',
    Advanced: '詳細設定',
    'Protocol version': 'プロトコルバージョン',
    'Postgres protocol version for the target connection. You might have to choose 3.0 here for some non-compliant Postgres proxies that do not implement automatic version negotiation.':
        'ターゲットへの接続に使う Postgres プロトコルのバージョンです。自動バージョンネゴシエーションを実装していない、仕様に準拠しない一部の Postgres プロキシでは、ここで 3.0 を選択する必要がある場合があります。',
    'Idle timeout': 'アイドルタイムアウト',
    "Human-readable duration (e.g., '30m', '1h', '2h30m'). Default: 10m":
        "人が読める形式の期間（例：'30m'、'1h'、'2h30m'）。デフォルト：10m",
    'How long an authenticated session can remain idle before requiring re-authentication. Examples: 30m, 1h, 2h30m. Leave empty for default (10m).':
        '認証済みセッションが再認証を求められるまでにアイドル状態でいられる時間です。例：30m、1h、2h30m。空欄にするとデフォルト（10m）になります。',
    'Default database name for connection examples':
        '接続例で使うデフォルトのデータベース名',
    'Default database name used in connection examples. This is only for display purposes and does not restrict which databases users can access. Leave empty to use the global default.':
        '接続例で使われるデフォルトのデータベース名です。表示のためだけのもので、ユーザーがアクセスできるデータベースは制限しません。空欄にすると全体のデフォルト値を使用します。',
    'Access control': 'アクセス制御',
    'Require administrator approval for each connection':
        '接続ごとに管理者の承認を必須にする',
    'Sessions are held after authentication — including ticket connections — until an administrator approves them. HTTP and Kubernetes requests are refused with a retryable response until then.':
        '認証後のセッションは、チケットによる接続も含めて、管理者が承認するまで保留されます。それまでの間、HTTP および Kubernetes のリクエストは再試行可能な応答で拒否されます。',
    'Leave empty to use the global default.':
        '空欄にすると全体のデフォルト値を使用します。',
    Connect: '接続',
    'Update configuration': '設定を更新',
    'Delete target {0}?': 'ターゲット {0} を削除しますか？',
    // admin/config/targets/Targets.svelte
    'Requires admin approval': '管理者の承認が必要',
    targets: 'ターゲット',
    'All groups': 'すべてのグループ',
    'Add a target': 'ターゲットを追加',
    'No targets yet': 'ターゲットはまだありません',
    'Targets are destinations on the internal network that your users will connect to':
        'ターゲットは、ユーザーが接続する内部ネットワーク上の接続先です',
    'Managed status': '管理状態',
    // admin/config/targets/http/HeadersEditor.svelte
    'Headers are added to all requests forwarded to the target.':
        'ヘッダーは、ターゲットに転送されるすべてのリクエストに追加されます。',
    'Some headers': '一部のヘッダー',
    'are automatically set by Warpgate.':
        'は Warpgate によって自動的に設定されます。',
    'Header name': 'ヘッダー名',
    'Header value': 'ヘッダーの値',
    'Add custom header': 'カスタムヘッダーを追加',
    // admin/config/targets/kubernetes/Options.svelte
    'Cluster URL': 'クラスター URL',
    'Auth Type': '認証の種類',
    Certificate: '証明書',
    'Client Certificate': 'クライアント証明書',
    'Client Private Key': 'クライアントの秘密鍵',
    'Bearer Token': 'ベアラートークン',
    'Impersonate-* headers': 'Impersonate-* ヘッダー',
    'Off (strip client headers)': 'オフ（クライアントのヘッダーを除去）',
    'Allow all (forward client headers as-is)':
        'すべて許可（クライアントのヘッダーをそのまま転送）',
    'Auto-impersonate under Warpgate username':
        'Warpgate のユーザー名で自動的に偽装',
    'Lets users act under any identity the target credential can impersonate.':
        'ターゲットの認証情報が偽装できる任意の ID としてユーザーが操作できるようにします。',
    "Sets Impersonate-User to the user's username. The target credential needs the impersonate RBAC verb.":
        'Impersonate-User にユーザーのユーザー名を設定します。ターゲットの認証情報には impersonate の RBAC 動詞が必要です。',
    // admin/config/targets/rdp/Options.svelte
    'Domain (optional)': 'ドメイン（任意）',
    'Kerberos KDC URL (optional)': 'Kerberos KDC の URL（任意）',
    'Enables Kerberos authentication (required for Protected Users).':
        'Kerberos 認証を有効にします（Protected Users では必須）。',
    'or a KDC proxy': '、または KDC プロキシの',
    'URL. Kerberos authentication requires that you use a DNS name for the target address.':
        'URL を指定します。Kerberos 認証を使う場合は、ターゲットのアドレスに DNS 名を使用する必要があります。',
    'Interactive logon': '対話型ログオン',
    "Shows the target's sign-in screen instead of logging on automatically. The credentials above are still used for network-level authentication.":
        '自動でログオンせず、ターゲットのサインイン画面を表示します。上記の認証情報は引き続きネットワークレベル認証に使用されます。',
    'Security level': 'セキュリティレベル',
    'Windows 2012 / 8+ (TLS 1.2 with legacy ciphers)':
        'Windows 2012 / 8 以降（TLS 1.2、レガシー暗号を含む）',
    'Windows 2008 R2 or older (TLS 1.0 with unsafe ciphers)':
        'Windows 2008 R2 以前（TLS 1.0、安全でない暗号を含む）',
    'Typically, RDP servers use self-signed certificates, so this is off by default.':
        '通常、RDP サーバーは自己署名証明書を使用するため、デフォルトではオフになっています。',
    Quality: '品質',
    'Compression between Warpgate and target': 'Warpgate とターゲット間の圧縮',
    Lossless: 'ロスレス',
    'Graphics pipeline (experimental)': 'グラフィックスパイプライン（実験的）',
    'If Warpgate and the RDP server are in the same network, lossless compression will significantly improve image quality, even if the client is connecting remotely. GNOME Remote Desktop and KDE KRDP require the graphics pipeline.':
        'Warpgate と RDP サーバーが同じネットワーク内にある場合、クライアントがリモートから接続していても、ロスレス圧縮によって画質が大幅に向上します。GNOME Remote Desktop と KDE KRDP ではグラフィックスパイプラインが必要です。',
    // admin/config/targets/ssh/CertificateOptions.svelte
    'Secret backend': 'シークレットバックエンド',
    'Select a backend': 'バックエンドを選択',
    'SSH engine mount': 'SSH エンジンのマウントパス',
    'Signing role': '署名用ロール',
    // admin/config/targets/ssh/KeyChecker.svelte
    'Looking for trusted keys...': '信頼済みの鍵を確認しています…',
    'There is a saved trusted key': '保存済みの信頼済み鍵があります',
    'There are no trusted host keys yet': '信頼済みのホスト鍵はまだありません',
    'Retrieving remote host key...': 'リモートのホスト鍵を取得しています…',
    Trust: '信頼',
    'Trust the new key': '新しい鍵を信頼',
    Recheck: '再確認',
    'Check host key': 'ホスト鍵を確認',
    // admin/config/targets/ssh/KeyCheckerResult.svelte
    'Remote host key is trusted': 'リモートのホスト鍵は信頼済みです',
    'Remote host key is not trusted yet':
        'リモートのホスト鍵はまだ信頼されていません',
    'Remote key': 'リモートの鍵',
    'Remote host key has changed!': 'リモートのホスト鍵が変更されています！',
    'Known trusted key': '既知の信頼済み鍵',
    'Current remote key': '現在のリモートの鍵',
    // admin/config/targets/ssh/Options.svelte
    'This is how Warpgate itself should connect to this target.':
        'Warpgate 自身がこのターゲットに接続する方法です。',
    'Jump host': '踏み台ホスト',
    'Direct connection': '直接接続',
    'Save changes to see the host key validation status':
        'ホスト鍵の検証状態を確認するには変更を保存してください',
    'This is how Warpgate itself will authenticate against the target.':
        'Warpgate 自身がターゲットに対して認証する方法です。',
    "Use the currently logged in user's name":
        '現在ログインしているユーザーの名前を使用',
    'Click the link on the right to see which key you should paste into':
        '右のリンクをクリックすると、次のファイルに貼り付ける鍵を確認できます：',
    "Warpgate's own private keys": 'Warpgate 自身の秘密鍵',
    "Certificate signed by a secret backend's SSH CA":
        'シークレットバックエンドの SSH CA で署名された証明書',
    Key: '鍵',
    'Shared keys': '共通の鍵',
    'Public key location (a note)': '公開鍵の場所（メモ）',
    'Where the public key is registered on the target, for example the path of its authorized_keys file. It is shown when the key is replaced. Warpgate never reads or changes that place.':
        'ターゲットのどこに公開鍵を登録したか（authorized_keys ファイルのパスなど）を書いておくメモです。鍵を入れ替えるときに表示されます。Warpgate がその場所を読んだり書き換えたりすることはありません。',
    '— shared': '— 共通',
    "This target now has its own key. Add this public key to the target's authorized_keys file.":
        'このターゲット専用の鍵を作成しました。この公開鍵をターゲットの authorized_keys ファイルに追加してください。',
    Security: 'セキュリティ',
    'Cryptography level': '暗号レベル',
    'Allow legacy algorithms (SHA-1, CBC, 3DES, DSA)':
        'レガシーなアルゴリズムを許可（SHA-1、CBC、3DES、DSA）',
    Modern: 'モダン',
    'Allowed channels': '許可するチャネル',
    'What users may open through this target. The gateway refuses anything switched off here before it reaches the target, and logs the refusal. Which commands may run is set on each role.':
        'ユーザーがこのターゲット経由で開けるものです。ここでオフにしたものは、ターゲットに届く前にゲートウェイが拒否し、その拒否をログに記録します。実行できるコマンドは、ロールごとに設定します。',
    'Exec only, no forwarding': 'exec のみ（フォワーディングなし）',
    'Allow everything': 'すべて許可',
    'Restricted: request types Warpgate cannot classify are refused too. Web SSH and the target selection menu need an interactive shell and a terminal.':
        '制限モード：Warpgate が分類できない種類のリクエストも拒否されます。Web ターミナルとターゲット選択メニューには、対話型シェルとターミナルが必要です。',
    'Command execution (exec)': 'コマンド実行（exec）',
    'Interactive shell': '対話型シェル',
    'Terminal (PTY) allocation': 'ターミナル（PTY）の割り当て',
    'SFTP subsystem': 'SFTP サブシステム',
    'Other subsystems': 'その他のサブシステム',
    'Local port forwarding (ssh -L, -W, -D)':
        'ローカルポートフォワーディング (ssh -L, -W, -D)',
    'Remote port forwarding (ssh -R)':
        'リモートポートフォワーディング (ssh -R)',
    'Local UNIX socket forwarding': 'ローカル UNIX ソケットフォワーディング',
    'Remote UNIX socket forwarding': 'リモート UNIX ソケットフォワーディング',
    'X11 forwarding': 'X11 フォワーディング',
    'Agent forwarding': 'エージェントフォワーディング',
    // admin/config/targets/vnc/Options.svelte
    'Authentication type': '認証の種類',
    // admin/config/users/AllowedIpRangesEditor.svelte
    'Allowed IP ranges (CIDR)': '許可する IP 範囲 (CIDR)',
    'Invalid CIDR notation. Use a format like 192.168.1.0/24 or 10.0.0.1/32.':
        'CIDR 表記が無効です。192.168.1.0/24 や 10.0.0.1/32 のような形式で入力してください。',
    'Add IP range': 'IP 範囲を追加',
    'If set, only connections from these IP ranges will be allowed. Use CIDR notation (e.g. 10.0.0.0/8, 192.168.1.0/24, or a single IP like 1.2.3.4/32). Leave empty to allow all IPs.':
        '設定すると、これらの IP 範囲からの接続のみが許可されます。CIDR 表記で入力してください（例：10.0.0.0/8、192.168.1.0/24、単一 IP なら 1.2.3.4/32）。空欄にするとすべての IP を許可します。',
    // admin/config/users/AuthPolicyEditor.svelte
    'MFA enforcement is on, but is set to exempt this user from MFA requirements because they have an SSO credential.':
        '多要素認証の強制は有効ですが、このユーザーは SSO 認証情報を持っているため、多要素認証の要件から除外する設定になっています。',
    'MFA enforcement is on: an OTP or an in-browser approval will be required in addition to this policy':
        '多要素認証の強制が有効です：このポリシーに加えて、OTP またはブラウザー内での承認が必要になります',
    'Any credential': '任意の認証情報',
    'No authentication methods available': '利用できる認証方式がありません',
    'You cannot disable HTTP for yourself: you would no longer be able to sign in to the web UI.':
        '自分自身の HTTP は無効にできません。Web UI にログインできなくなるためです。',
    'This user cannot sign in through this entry point. Access to targets is set by roles.':
        'このユーザーは、この入り口からは入れません。ターゲットへのアクセスはロールで決まります。',
    'This protocol always requires a password.':
        'このプロトコルでは常にパスワードが必要です。',
    'Required by global MFA enforcement.':
        '全体の多要素認証の強制により必須です。',
    'The user has no credential of this kind yet.':
        'このユーザーはこの種類の認証情報をまだ持っていません。',
    'Not supported by this protocol.':
        'このプロトコルではサポートされていません。',
    'In-browser approval': 'ブラウザー内での承認',
    // admin/config/users/CredentialEditor.svelte
    'Add password': 'パスワードを追加',
    'SSH keys are managed by LDAP': 'SSH 鍵は LDAP で管理されています',
    'Add public key': '公開鍵を追加',
    'Public key credentials will be loaded from LDAP':
        '公開鍵の認証情報は LDAP から読み込まれます',
    'Add OTP': 'OTP を追加',
    'Add SSO': 'SSO を追加',
    "This is how this user will authenticate themselves against Warpgate's native protocol endpoints.":
        'このユーザーが Warpgate のネイティブプロトコルのエンドポイントに対して認証する方法です。',
    'No credentials added': '認証情報が追加されていません',
    'The old password could not be removed. Delete it to finish the change.':
        '古いパスワードを削除できませんでした。変更を終えるには、このパスワードを削除してください。',
    'Users need credentials to authenticate with Warpgate':
        'Warpgate で認証するには、ユーザーに認証情報が必要です',
    'Single sign-on': 'シングルサインオン',
    'Auth policy': '認証ポリシー',
    'Auth policy decides which minimum set of credentials is required for each protocol. For example, you can force SSH authentication to require both a key and an OTP (given the user has them).':
        '認証ポリシーは、プロトコルごとに最低限必要な認証情報の組み合わせを決めます。たとえば、SSH 認証で鍵と OTP の両方を必須にできます（ユーザーが両方を持っている場合）。',
    'Permanently revoke certificate? This cannot be undone.':
        '証明書を完全に失効させますか？この操作は元に戻せません。',
    // admin/config/users/User.svelte
    User: 'ユーザー',
    'Unlink from LDAP': 'LDAP とのリンクを解除',
    'Auto-link to LDAP': 'LDAP に自動リンク',
    'decide which targets this user is allowed to access. Add the same access role to both the user and the target to grant access.':
        'は、このユーザーがアクセスできるターゲットを決めます。ユーザーとターゲットの両方に同じアクセスロールを追加すると、アクセスが許可されます。',
    Expired: '期限切れ',
    'Assigning an': 'このユーザーに',
    'Admin role': '管理権限ロール',
    'will give this user access to this admin area. The default':
        'を割り当てると、この管理画面にアクセスできるようになります。デフォルトの',
    'role gives full access, but you can create more limited roles.':
        'ロールはすべての操作が可能ですが、より制限されたロールを作成することもできます。',
    'Edit assignment: {0}': '割り当てを編集：{0}',
    'Expiry date': '有効期限',
    'Expires at': '有効期限',
    Never: 'なし',
    'Custom...': 'カスタム…',
    'Delete user {0}?': 'ユーザー {0} を削除しますか？',
    // Disabling a whole account (also admin/config/agents/Agent.svelte)
    Disable: '無効にする',
    Enable: '有効にする',
    'Disable {0}? Their open sessions are closed.':
        '{0} を無効にしますか？開いているセッションはすべて閉じられます。',
    'You cannot delete your own user or remove your own admin roles. Another administrator can.':
        '自分自身のユーザーを削除することや、自分の管理権限ロールを外すことはできません。ほかの管理者なら行えます。',
    Permanent: '無期限',
    // admin/config/users/Users.svelte
    users: 'ユーザー',
    'Add a user': 'ユーザーを追加',
    'Add from LDAP': 'LDAP から追加',
    // admin/lib/AppearancePicker.svelte (Color, None: above)
    Appearance: '見た目',
    Icon: 'アイコン',
    'Preview:': 'プレビュー：',
    Saved: '保存しました',
    // fork-i18n/LanguageSwitcher.svelte (listed in dynamic-texts.txt)
    'Could not save the language': '言語を保存できませんでした',
    // common/appearance-marks/marks.ts: colour and icon names in the picker
    // (User, Group, Key, Network: above)
    Red: '赤',
    Orange: 'オレンジ',
    Yellow: '黄',
    Green: '緑',
    Teal: 'ティール',
    Blue: '青',
    Indigo: 'インディゴ',
    Purple: '紫',
    Pink: 'ピンク',
    Gray: 'グレー',
    'User in a tie': 'ネクタイの人',
    'User with a shield': '盾と人',
    'User with a gear': '歯車と人',
    'Masked user': '覆面の人',
    Robot: 'ロボット',
    Server: 'サーバー',
    Database: 'データベース',
    Disk: 'ディスク',
    Desktop: 'デスクトップ',
    Laptop: 'ノートパソコン',
    Phone: 'スマートフォン',
    Chip: 'チップ',
    Cloud: 'クラウド',
    Globe: '地球儀',
    Terminal: 'ターミナル',
    Code: 'コード',
    Box: '箱',
    Cube: 'キューブ',
    Cubes: 'キューブ（複数）',
    Lock: '錠前',
    Shield: '盾',
    Fingerprint: '指紋',
    House: '家',
    Building: 'ビル',
    Factory: '工場',
    Flask: 'フラスコ',
    Star: '星',
    Flag: '旗',
    Bolt: '稲妻',
    Fire: '炎',
    Leaf: '葉',
    Rocket: 'ロケット',
    Bug: '虫',
    Gear: '歯車',
    Wrench: 'レンチ',
    Toolbox: '工具箱',
    Book: '本',
    Folder: 'フォルダー',
    Envelope: '封筒',
    Bell: 'ベル',
    Moon: '月',
    Sun: '太陽',
    Snowflake: '雪の結晶',
    Tree: '木',
    // admin/lib/LogoInput.svelte
    Logo: 'ロゴ',
    'No image selected': '画像が選択されていません',
    Choose: '選択',
    'Replaces the Warpgate logo in the header and on the login page. PNG, JPEG, GIF, WebP or SVG up to 4 MB.':
        'ヘッダーとログインページの Warpgate ロゴを置き換えます。PNG、JPEG、GIF、WebP、SVG 形式で 4 MB まで。',
    // admin/lib/ManagedObjectStatus.svelte
    'Managed by {0}': '{0} で管理',
    Release: '管理を解除',
    'Release this object to make it editable? If the GitOps source still contains it, future syncs will fail until it is removed or marked with `adopt_existing` in GitOps.':
        'このオブジェクトの管理を解除して編集可能にしますか？GitOps のソースにまだ含まれている場合、GitOps 側で削除するか `adopt_existing` を付けるまで、以降の同期は失敗します。',
    // admin/lib/SchemaNode.svelte
    required: '必須',
    default: 'デフォルト：',
    // admin/lib/store.ts
    Assign: '割り当て',
    View: '閲覧',
    Terminate: '終了',
    Approve: '承認',
    'Edit configuration': '設定の編集',
    'Manage admin roles': '管理権限ロールの管理',
    'Manage GitOps': 'GitOps の管理',
    // admin/config/AdminRole.svelte: categories and warnings from admin/lib/store.ts
    Configuration: '設定',
    Other: 'その他',
    'A GitOps sync can change any target, access role and SSH key, and an export contains their credentials; use with care.':
        'GitOps の同期はターゲット・アクセスロール・SSH 鍵を何でも変えられ、エクスポートにはその認証情報が含まれます。注意して付与してください。',
    'Grants the ability to manage admin roles; use with care.':
        '管理権限ロールを管理できるようになります。注意して付与してください。',
    // admin/config/parameters/PostQuantumServices.svelte
    'SSO providers': 'SSO プロバイダー',
    'Recording storage': '録画ストレージ',
    'AWS APIs': 'AWS API',
    // admin/log-viewer/LogViewer.svelte
    'Search...': '検索…',
    'Clear view and reload latest log':
        '表示をクリアして最新のログを再読み込み',
    'Download all matching logs': '一致するログをすべてダウンロード',
    Time: '時刻',
    Session: 'セッション',
    Event: 'イベント',
    Granted: '付与：',
    'access role to': 'アクセスロール、対象ユーザー：',
    'until {0}': '、期限：{0}',
    Revoked: '失効：',
    'access role from': 'アクセスロール、対象ユーザー：',
    'admin role to': '管理権限ロール、対象ユーザー：',
    'admin role from': '管理権限ロール、対象ユーザー：',
    'Created user': 'ユーザーを作成：',
    'Deleted user': 'ユーザーを削除：',
    Authenticated: '認証成功：',
    'from {0}': '送信元：{0}',
    'Authentication failed': '認証失敗',
    'Target session started for': 'ターゲットセッション開始：',
    'on target': '、ターゲット：',
    'Target session ended for': 'ターゲットセッション終了：',
    '{0} {1} credential': '{0}：{1} 認証情報',
    'Created ticket for': 'チケットを作成：',
    'to target': '、ターゲット：',
    'Deleted ticket for': 'チケットを削除：',
    targeting: '、対象：',
    'Web approval bypassed for': 'Web 承認をバイパス：',
    on: '、対象：',
    ran: 'が実行：',
    '(image entrypoint)': '（イメージのエントリーポイント）',
    in: '、Pod：',
    container: '、コンテナー：',
    'attached to': 'がアタッチ、Pod：',
    forwarded: 'がポートフォワーディング',
    'port(s)': '、ポート：',
    from: '、Pod：',
    'Cluster rejected': 'クラスターが拒否：',
    for: '、ユーザー：',
    'added debug container': 'がデバッグコンテナーを追加：',
    '({0}) to': '（{0}）、Pod：',
    created: '作成',
    updated: '更新',
    '{0} pod': 'が Pod を{0}：',
    'no images named': 'イメージ指定なし',
    'on node': '、ノード：',
    privileged: '特権',
    'no response': '応答なし',
    sent: 'が送信：',
    'no content type': 'Content-Type なし',
    'with a body Warpgate could not read ({0}, {1} bytes: {2}) on':
        '（Warpgate が読み取れないボディ。{0}、{1} バイト、理由：{2}）、対象：',
    'not audited in detail': '詳細は監査対象外',
    'Load older': 'さらに古いログを読み込む',
    'End of the log': 'ログの終わり',
    // admin/log-viewer/ResourceChangeEntry.svelte
    set: '設定',
    changed: '変更',
    // admin/player/LiveDesktopFromJoin.svelte, LiveTerminalFromJoin.svelte
    'live from now': '開いた時点からのライブ',
    'live from now (some updates skipped)':
        '開いた時点からのライブ（一部の更新を飛ばしました）',
    'live from now (some output skipped)':
        '開いた時点からのライブ（一部の出力を飛ばしました）',
    'not live': 'ライブではありません',
    ended: '終了',
    connecting: '接続中',
    // admin/player/PlayerToolbar.svelte
    Live: 'ライブ',
    'Go live': 'ライブ表示に切り替え',
    // admin/status/AgentReport.svelte
    Target: 'ターゲット',
    'You have no permission to view agent reports.':
        'エージェントレポートを閲覧する権限がありません。',
    unknown: '不明',
    Kind: '種類',
    '{0} (deleted)': '{0}（削除済み）',
    Filed: '提出日時',
    '(deleted)': '（削除済み）',
    'Ticket request': 'チケットの申請',
    Credential: '認証情報',
    Report: 'レポート',
    'Written by the agent. Shown as plain text: links and markup in it are not followed or rendered.':
        'エージェントが作成した内容です。プレーンテキストとして表示され、リンクやマークアップは処理・表示されません。',
    'Discussion from Discord': 'Discord でのやり取り',
    "Recorded from the report's Discord thread. Shown as plain text.":
        'レポートの Discord スレッドから記録した内容です。プレーンテキストとして表示されます。',
    // admin/status/AgentReports.svelte
    'Reports filed by agent accounts: periodic checks, vulnerability investigations and work logs. Warpgate keeps the full report; chat notifications only link here. Report text is written by the agent and is shown as plain text.':
        'エージェントアカウントが提出したレポート（定期チェック、脆弱性調査、作業ログ）です。レポート全文は Warpgate が保持し、チャット通知にはここへのリンクのみが含まれます。レポート本文はエージェントが作成したもので、プレーンテキストとして表示されます。',
    'agent reports': 'エージェントレポート',
    'Any kind': 'すべての種類',
    'Periodic check': '定期チェック',
    Vulnerability: '脆弱性',
    'Work log': '作業ログ',
    Severity: '重大度',
    'Any severity': 'すべての重大度',
    Critical: '緊急',
    High: '高',
    Medium: '中',
    Low: '低',
    Info: '情報',
    'Any agent': 'すべてのエージェント',
    From: '開始',
    To: '終了',
    'No reports match these filters.':
        'この絞り込み条件に一致するレポートはありません。',
    // admin/status/GitopsDryRunModal.svelte
    'From {0}': 'ソース：{0}',
    at: '· リビジョン：',
    Changed: '変更',
    '{0} unchanged': '変更なし：{0} 件',
    'Nothing to apply.': '適用する変更はありません。',
    'Sync now': '今すぐ同期',
    Adopt: '取り込み',
    Blocked: 'ブロック',
    'Delete (needs a forced sync)': '削除（強制同期が必要）',
    Collision: '衝突',
    'Keep (pruning is off)': '保持（prune は無効）',
    Unchanged: '変更なし',
    // admin/status/GitopsHistory.svelte
    gitops: 'GitOps',
    Failed: '失敗',
    Applied: '適用済み',
    'Objects added': '追加されたオブジェクト',
    'Objects updated or adopted': '更新または取り込まれたオブジェクト',
    'Deletions held back by the mass-deletion guard':
        '大量削除ガードにより保留された削除',
    "Objects that can't be changed; see the error":
        '変更できないオブジェクト（エラーを参照）',
    'Objects deleted': '削除されたオブジェクト',
    '· last checked': '· 最終確認：',
    'Current revision': '現在のリビジョン',
    History: '履歴',
    'No syncs yet': 'まだ同期されていません',
    'Set a source in GitOps settings':
        'GitOps の設定でソースを指定してください',
    Configure: '設定',
    'Dry run': 'ドライラン',
    'Dry run a file': 'ファイルをドライラン',
    'This sync would delete more than half ({0}) of all managed objects. Sync anyway?':
        'この同期では、管理対象オブジェクトの半数以上（{0} 件）が削除されます。それでも同期しますか？',
    // admin/status/KubernetesExchange.svelte
    Bodies: 'ボディ',
    'Request ({0})': 'リクエスト ({0})',
    'Response ({0})': 'レスポンス ({0})',
    'No items': '項目なし',
    Namespace: '名前空間',
    'Full entry': 'エントリー全体',
    'No body': 'ボディなし',
    // admin/status/KubernetesRecording.svelte
    'Show more': 'さらに表示',
    // admin/status/HttpRecording.svelte
    'What is recorded': '記録する内容',
    'No response': '応答なし',
    Body: '本体',
    'Truncated ({0} bytes in all)': '途中まで（全体 {0} バイト）',
    '{0} bytes': '{0} バイト',
    // admin/status/LoginProtection.svelte
    Retry: '再試行',
    'blocked IPs': 'ブロック中の IP',
    'locked users': 'ロック中のユーザー',
    'failed attempts (1h)': '失敗した試行（1 時間）',
    'failed attempts (24h)': '失敗した試行（24 時間）',
    'Blocked IPs': 'ブロック中の IP',
    'Block #{0} · expires': 'ブロック #{0} · 有効期限：',
    Unblock: 'ブロック解除',
    'Locked users': 'ロック中のユーザー',
    expires: '有効期限：',
    'manual unlock required': '手動でのロック解除が必要',
    Unlock: 'ロック解除',
    'Unblock {0}? This allows new login attempts from this address.':
        '{0} のブロックを解除しますか？このアドレスからの新たなログイン試行が可能になります。',
    'Unlock {0}? This allows the account to log in immediately.':
        '{0} のロックを解除しますか？このアカウントはすぐにログインできるようになります。',
    // admin/status/NetworkStatus.svelte
    'network status': 'ネットワークの状態',
    'Protocol listeners': 'プロトコルのリスナー',
    'Background tasks': 'バックグラウンドタスク',
    'Database cleanup': 'データベースの整理',
    'Log storage': 'ログの保存',
    '{0} entries not stored since {1}':
        '{1} 以降、{0} 件を保存できませんでした',
    'Dead node cleanup': '停止ノードの整理',
    'Cluster heartbeat': 'クラスターのハートビート',
    'Login state cleanup': 'ログイン状態の整理',
    'Login protection cleanup': 'ログイン保護の整理',
    'Session change notices': 'セッション変更の通知',
    'Closing expired access': '期限切れのアクセスの切断',
    'Approvals from other nodes': '他ノードの承認の反映',
    'Masked secrets reload': 'マスクするシークレットの読み直し',
    'Config file watch': '設定ファイルの監視',
    'GitOps sync': 'GitOps 同期',
    'Credential encryption': '資格情報の暗号化',
    Stopped: '停止中',
    'Default certificate': 'デフォルトの証明書',
    'SNI certificate': 'SNI 証明書',
    'Client IP detection': 'クライアント IP の検出',
    "Shows exactly how this client's IPs is being detected by Warpgate.":
        'このクライアントの IP を Warpgate がどのように検出しているかを表示します。',
    "Your setup must ensure that Warpgate can see the actual client's IP address instead of the IP of a reverse proxy or a load balancer. This ensures that both audit and login protection will work correctly.":
        'Warpgate がリバースプロキシやロードバランサーの IP ではなく、実際のクライアントの IP アドレスを取得できるように構成する必要があります。これにより、監査とログイン保護の両方が正しく機能します。',
    'Peer IP as seen by the server': 'サーバーから見たピア IP',
    'X-Forwarded-For header value': 'X-Forwarded-For ヘッダーの値',
    'not present': 'なし',
    'Trust X-Forwarded-* headers': 'X-Forwarded-* ヘッダーを信頼',
    disabled: '無効',
    enabled: '有効',
    'Detected client IP': '検出されたクライアント IP',
    // admin/status/EncryptedRecording.svelte
    Encrypted: '暗号化済み',
    'How to read it': '読み方',
    'Download {0} (.tar)': '{0} をダウンロード（.tar）',
    'Traffic (tcpdump)': '通信（tcpdump）',
    Data: 'データ',
    Index: 'インデックス',
    // admin/status/Recording.svelte
    'session recording': 'セッション録画',
    'Download tcpdump file': 'tcpdump ファイルをダウンロード',
    // admin/status/Requests.svelte
    requests: '申請',
    'When your user requests a ticket or a just-in-time session approval, the request will appear here.':
        'ユーザーがチケットやジャストインタイムのセッション承認を申請すると、ここに表示されます。',
    'You have no permission to view requests.':
        '申請を閲覧する権限がありません。',
    'Nothing right now': '現在はありません',
    'is connecting to': 'が接続を要求：',
    'Approve for {0}': '{0} の間承認',
    'Approve for all targets for {0}':
        'すべてのターゲットに対して {0} の間承認',
    'Approve this time only': '今回のみ承認',
    Reject: '拒否',
    'requests access to': 'がアクセスを申請：',
    'requests the role': 'がロールを申請：',
    '⚠️ Heavy request': '⚠️ 重い申請',
    'Any command, secrets not masked':
        '任意のコマンド・シークレットのマスクなし',
    'Any command': '任意のコマンド',
    'Secrets not masked': 'シークレットのマスクなし',
    'Permanent ·': '無期限 ·',
    'Grant {0} to {1} for {2}?': '{1} に {0} を {2} の間付与しますか？',
    'Grant {0} to {1}?': '{1} に {0} を付与しますか？',
    'Requests for a target can no longer be approved. Deny it; the requester can ask for a role instead.':
        'ターゲットへの申請は承認できなくなりました。却下してください。申請者はロールを申請できます。',
    'Permanent requests can no longer be approved. Deny it; the requester can ask for a limited time instead.':
        '無期限の申請は承認できなくなりました。却下してください。申請者は期間を指定して申請できます。',
    'The role is removed again when the time is up.':
        '期間が過ぎるとロールは外されます。',
    'Deny the request from {0} for {1}?': '{0} の {1} の申請を却下しますか？',
    Review: '審査',
    to: '→',
    'Reason (optional)': '理由（任意）',
    'Why is this being denied?': '却下の理由を入力してください',
    Deny: '却下',
    'The role stays in force another way.':
        'ロールは別の付与によって引き続き有効です。',
    'Cancel approval': '承認を取り消す',
    'was approved to connect to': 'の接続を承認済み：',
    '· Reused until': '· 再利用の期限：',
    'was granted the role': 'にロールを付与済み：',
    'Cancel this approval?': 'この承認を取り消しますか？',
    'The role this approval granted ends now, and the sessions that need it close.':
        'この承認で付与したロールはすぐに終了し、それが必要なセッションは閉じます。',
    'This connection closes now, and the approval is not reused.':
        'この接続はすぐに閉じ、承認は再利用されなくなります。',
    Keep: '取り消さない',
    'This approval has already ended or was cancelled.':
        'この承認はすでに終了しているか、取り消されています。',
    // admin/status/Session.svelte
    '{0} session': '{0} セッション',
    '{0} long': '所要時間：{0}',
    '· on {0}': '· ノード：{0}',
    "This page shows the overview and the log of a single user's session.":
        'このページには、1 つのユーザーセッションの概要とログが表示されます。',
    'Connected from': '接続元',
    'Authenticated as': '認証ユーザー',
    'Logging in': 'ログイン中',
    'Not authenticated': '未認証',
    'Not authenticated yet': 'まだ認証されていません',
    'Requesting approval for': '承認を申請中：',
    'Approved for': '承認済み：',
    'Rejected for': '却下：',
    'Request timed out for': '申請がタイムアウト：',
    by: '対応者：',
    'Connected to': '接続先：',
    'a now deleted target': '削除済みのターゲット',
    'via {0}': '{0} 経由',
    Disconnected: '切断',
    'Close session now': '今すぐセッションを閉じる',
    // admin/status/Sessions.svelte
    '<not logged in>': '<未ログイン>',
    '<logging in>': '<ログイン中>',
    'This is the': 'ここは',
    'admin area': '管理エリア',
    '. On this page you can see the connection history between your users and your targets.':
        'です。このページでは、ユーザーとターゲット間の接続履歴を確認できます。',
    'You have no permission to view sessions.':
        'セッションを閲覧する権限がありません。',
    'active sessions': 'アクティブなセッション',
    'Close all': 'すべて閉じる',
    'no active sessions': 'アクティブなセッションはありません',
    'Active only': 'アクティブのみ',
    'Logged in only': 'ログイン済みのみ',
    Protocol: 'プロトコル',
    'Source IP': '送信元 IP',
    Duration: '期間',
    'Start time': '開始時刻',
    // admin/status/SshAudit.svelte
    'SSH audit': 'SSH 監査',
    Refresh: '再読み込み',
    'Latest {0} audit entries': '最新の監査エントリー {0} 件',
    '· Updated {0}': '· 更新：{0}',
    'Target sessions linked': '紐付けられたターゲットセッション',
    'SFTP bytes transferred': 'SFTP 転送バイト数',
    'SFTP audit gaps': 'SFTP 監査の欠落',
    'Filter SSH activity': 'SSH アクティビティを絞り込み',
    'View session': 'セッションを表示',
    'No matching audit activity': '一致する監査アクティビティはありません',
    'Session linked': 'セッションの紐付け',
    'Session expired': 'セッションの期限切れ',
    'Exec requested': 'exec の要求',
    'Shell command': 'シェルコマンド',
    'SFTP operation': 'SFTP 操作',
    'SFTP audit gap': 'SFTP 監査の欠落',
    'SFTP interrupted': 'SFTP の中断',
    'Approval requested': '承認の申請',
    'Approval decided': '承認の決定',
    // admin/status/Status.svelte
    Sessions: 'セッション',
    Requests: '申請',
    'Agent reports': 'エージェントレポート',
    'Network status': 'ネットワークの状態',
    // common/AuthBar.svelte
    '(ticket auth)': '（チケット認証）',
    'Log out everywhere': 'すべての場所からログアウト',
    'Log out options': 'ログアウトのオプション',
    'Log out of Warpgate': 'Warpgate からログアウト',
    'Log out': 'ログアウト',
    // common/BannerModal.svelte
    Acknowledge: '確認しました',
    // common/ConnectionInstructions.svelte
    'Example SSH command': 'SSH コマンドの例',
    'Example SCP command': 'SCP コマンドの例',
    'SSH endpoint': 'SSH エンドポイント',
    'SSH username': 'SSH ユーザー名',
    'Access URL': 'アクセス URL',
    'Alternatively, set the': 'または、URL にアクセスする際に',
    or: 'または',
    'header when accessing the URL:': 'ヘッダーを設定してください：',
    'Authorization header': 'Authorization ヘッダー',
    'X-Warpgate-Ticket header': 'X-Warpgate-Ticket ヘッダー',
    'Example MySQL command': 'MySQL コマンドの例',
    'Example database URL': 'データベース URL の例',
    'MySQL endpoint': 'MySQL エンドポイント',
    'MySQL username': 'MySQL ユーザー名',
    "Make sure you've set your client to require TLS and allowed cleartext password authentication.":
        'クライアントで TLS を必須にし、平文パスワード認証を許可していることを確認してください。',
    'Example PostgreSQL command': 'PostgreSQL コマンドの例',
    'PostgreSQL endpoint': 'PostgreSQL エンドポイント',
    'PostgreSQL username': 'PostgreSQL ユーザー名',
    'Kubeconfig file': 'kubeconfig ファイル',
    'Example kubectl command': 'kubectl コマンドの例',
    'The ticket already specifies the target and no other credentials are needed. One ticket use opens a session that is shared by requests matching the same source IP and the same Warpgate node for the Kubernetes session lifetime. In a round-robin cluster, at least as many uses are needed as there are nodes in the cluster.':
        'チケットにはすでにターゲットが指定されているため、他の認証情報は不要です。チケットを 1 回使用するとセッションが開き、Kubernetes セッションの有効期間中、同じ送信元 IP かつ同じ Warpgate ノードに一致するリクエストで共有されます。ラウンドロビン構成のクラスターでは、少なくともクラスター内のノード数と同じ回数の使用が必要です。',
    'OIDC with kubelogin': 'kubelogin による OIDC',
    'Certificate authentication': '証明書認証',
    'Requires the': 'この方法には',
    '(oidc-login) kubectl plugin.':
        '(oidc-login) kubectl プラグインが必要です。',
    'Choose a certificate': '証明書を選択',
    'Key available': '鍵あり',
    'No private key': '秘密鍵なし',
    "This certificate's private key is stored locally in this browser and can be used to generate a kubeconfig with working credentials.":
        'この証明書の秘密鍵はこのブラウザーにローカル保存されているため、そのまま使える認証情報を含む kubeconfig を生成できます。',
    "This certificate's private key is not stored locally in this browser. You can still generate a kubeconfig, but it will contain placeholders for authentication and won't work until you fill in the actual certificate and key data.":
        'この証明書の秘密鍵はこのブラウザーにローカル保存されていません。kubeconfig は生成できますが、認証部分はプレースホルダーになるため、実際の証明書と鍵のデータを入力するまで動作しません。',
    'Issue a new certificate': '新しい証明書を発行',
    'Issue a certificate': '証明書を発行',
    'There is no certificate selected.': '証明書が選択されていません。',
    'The private key for this certificate is not stored in this browser.':
        'この証明書の秘密鍵はこのブラウザーに保存されていません。',
    'The kubeconfig will contain placeholders for authentication.':
        'kubeconfig の認証部分はプレースホルダーになります。',
    'You need a certificate credential to connect to this target.':
        'このターゲットに接続するには証明書の認証情報が必要です。',
    'You can issue a new certificate using the button above and enable the "Store in browser" option to generate a ready-to-use kubeconfig.':
        '上のボタンで新しい証明書を発行し、「ブラウザーに保存」オプションを有効にすると、すぐに使える kubeconfig を生成できます。',
    'Save the kubeconfig above to a file (e.g.':
        '上記の kubeconfig をファイル（例：',
    ') and use it with kubectl.': '）に保存し、kubectl で使用してください。',
    'RDP endpoint': 'RDP エンドポイント',
    'RDP username': 'RDP ユーザー名',
    'VNC endpoint': 'VNC エンドポイント',
    'VNC username': 'VNC ユーザー名',
    // common/CredentialUsedStateBadge.svelte
    'Not used recently': '最近は未使用',
    'Used recently': '最近使用',
    'Never used': '未使用',
    'Added on: {0}': '追加日：{0}',
    'Last used: {0}': '最終使用：{0}',
    // common/DurationInput.svelte
    Unit: '単位',
    // common/GettingStarted.svelte
    'getting started': 'はじめに',
    Dismiss: '閉じる',
    'Check out the documentation': 'ドキュメントを見る',
    'Targets are the servers and services that your users will connect to through Warpgate':
        'ターゲットとは、ユーザーが Warpgate を経由して接続するサーバーやサービスです',
    'Add a non-admin user': '管理者以外のユーザーを追加',
    'Create separate non-admin user accounts for your users':
        'ユーザーごとに管理者ではない個別のユーザーアカウントを作成します',
    'Dismissing the tutorial will hide the green hints throughout the UI':
        'チュートリアルを閉じると、UI 全体の緑色のヒントが非表示になります',
    // common/ItemList.svelte
    'Nothing found': '見つかりません',
    // common/ListOverflowMenu.svelte
    Columns: '列',
    Groups: 'グループ',
    'Collapse all': 'すべて折りたたむ',
    'Expand all': 'すべて展開',
    // common/RequestsButton.svelte
    '{0} user request{1}': '{0} 件のユーザー申請',
    'awaiting your action': '（対応待ち）',
    // common/SecretRefInput.svelte
    'References an external secret': '外部シークレットを参照',
    'Enter directly': '直接入力',
    'Use secret backend': 'シークレットバックエンドを使用',
    'Secret reference': 'シークレット参照',
    Backend: 'バックエンド',
    'No secret backends. Add one under':
        'シークレットバックエンドがありません。次の場所で追加してください：',
    'Config → Secret backends': '設定 → シークレットバックエンド',
    'Path (mount/path, KV v2, without the data/ segment)':
        'パス（mount/path 形式、KV v2、data/ セグメントは不要）',
    Field: 'フィールド',
    'Also used by': '他の使用箇所：',
    'SSH client key {0}': 'SSH クライアント鍵 {0}',
    'Checking…': '確認中…',
    'Secret is available': 'シークレットは利用可能です',
    // common/ThemeSwitcher.svelte
    'Switch theme': 'テーマを切り替え',
    'Dark theme': 'ダークテーマ',
    'Light theme': 'ライトテーマ',
    'Automatic theme': '自動テーマ',
    // common/WebClientStatus.svelte
    'Session not found. It may have expired or been closed.':
        'セッションが見つかりません。期限切れか、閉じられた可能性があります。',
    // embed/EmbeddedUI.svelte
    Home: 'ホーム',
    // gateway/ApiTokenManager.svelte
    'Create token': 'トークンを作成',
    'Warpgate has full REST API coverage, as well as a Terraform provider and a community-maintained Kubernetes operator.':
        'Warpgate はすべての機能を REST API で提供しており、Terraform プロバイダーやコミュニティが保守する Kubernetes オペレーターも利用できます。',
    'Your new token (shown only once)':
        '新しいトークン（一度だけ表示されます）',
    'No tokens yet': 'トークンはまだありません',
    'Tokens let you manage Warpgate programmatically via its API':
        'トークンを使うと、API 経由で Warpgate をプログラムから管理できます',
    // gateway/App.svelte, gateway/Docs.svelte
    Sections: 'セクション',
    Documentation: 'ドキュメント',
    Admin: '管理画面',
    '{0} authentication request': '{0} 認証リクエスト',
    // gateway/AuthorizeTerminal.svelte
    'Connect a terminal': 'ターミナルを接続',
    'Done. You can close this tab and return to {0}.':
        '完了しました。このタブを閉じて {0} に戻ってください。',
    'Request denied. You can close this tab.':
        'リクエストを拒否しました。このタブは閉じてかまいません。',
    'Only approve if you just started this from {0} yourself.':
        'ご自身で {0} からこの操作を開始した場合にのみ承認してください。',
    'An application calling itself': '名前を',
    ', listening at': 'と名乗り、お使いのコンピューターの',
    'on your computer, is asking to access Warpgate as':
        'で待ち受けているアプリケーションが、次のユーザーとして Warpgate へのアクセスを求めています：',
    'Approving this will:': '承認すると次の処理が行われます：',
    'create an API token labelled': 'ラベルが',
    'with {0}, valid until {1}': 'の API トークンを作成（{0}、有効期限 {1}）',
    'keep using the SSH key “{0}” already on your account':
        'アカウントに登録済みの SSH 鍵「{0}」を引き続き使用',
    'add a new SSH key to your account:': 'アカウントに新しい SSH 鍵を追加：',
    "Your administrator does not allow managing your own credentials, so the SSH key can't be added.":
        '管理者が自身の認証情報の管理を許可していないため、SSH 鍵を追加できません。',
    // gateway/CreateApiTokenModal.svelte
    'New API token': '新しい API トークン',
    'Descriptive label': 'わかりやすいラベル',
    Expiry: '有効期限',
    'Maximum: {0}': '最大：{0}',
    // gateway/CredentialManager.svelte
    'Your account has no password set':
        'アカウントにパスワードが設定されていません',
    'Password set': 'パスワード設定済み',
    'Multiple passwords set': '複数のパスワードが設定済み',
    'Set password': 'パスワードを設定',
    'Reset password': 'パスワードをリセット',
    "Your credential policy requires using a password for authentication. Without one, you won't be able to log in.":
        '認証情報ポリシーにより、認証にはパスワードが必要です。パスワードがないとログインできません。',
    'One-time passwords': 'ワンタイムパスワード',
    'Add device': 'デバイスを追加',
    'OTP device': 'OTP デバイス',
    'One-time passwords are required on this server - add another device first':
        'このサーバーではワンタイムパスワードが必須です。先に別のデバイスを追加してください',
    "Your credential policy requires using a one-time password for authentication. Without one, you won't be able to log in.":
        '認証情報ポリシーにより、認証にはワンタイムパスワードが必要です。ワンタイムパスワードがないとログインできません。',
    'One-time passwords are required on this server.':
        'このサーバーではワンタイムパスワードが必須です。',
    'Add an authenticator app as a second factor for logging in.':
        'ログインの 2 要素目として認証アプリを追加します。',
    'Public keys': '公開鍵',
    'Add key': '鍵を追加',
    "Your credential policy requires using a public key for authentication. Without one, you won't be able to log in.":
        '認証情報ポリシーにより、認証には公開鍵が必要です。公開鍵がないとログインできません。',
    'Add an SSH public key to connect to SSH targets without a password.':
        'SSH 公開鍵を追加すると、パスワードなしで SSH ターゲットに接続できます。',
    Certificates: '証明書',
    "Your credential policy requires using a certificate for authentication. Without one, you won't be able to log in.":
        '認証情報ポリシーにより、認証には証明書が必要です。証明書がないとログインできません。',
    'Issue a client certificate to connect to Kubernetes targets.':
        'Kubernetes ターゲットに接続するためのクライアント証明書を発行します。',
    'Permanently revoke certificate?': '証明書を完全に失効させますか？',
    // gateway/Login.svelte
    'Log in': 'ログイン',
    Welcome: 'ようこそ',
    'Continue login': 'ログインを続行',
    'Incorrect credentials': '認証情報が正しくありません',
    'Login denied: your IP address is not in the allowed range for this user':
        'ログインが拒否されました：IP アドレスがこのユーザーの許可範囲外です',
    // gateway/MfaSetup.svelte
    'Multi-factor authentication setup': '多要素認証の設定',
    'Before you can use Warpgate, you need to add a second authentication factor to protect your account.':
        'Warpgate を使用する前に、アカウントを保護するため 2 要素目の認証を追加する必要があります。',
    'Set up one-time password': 'ワンタイムパスワードを設定',
    // gateway/OutOfBandAuth.svelte
    'Authorization request': '許可リクエスト',
    'Ensure this security key matches your authentication prompt:':
        'このセキュリティキーが認証画面に表示されているものと一致することを確認してください：',
    'Authorize this {0} session?': 'この {0} セッションを許可しますか？',
    Requested: 'リクエスト日時',
    Rejected: '却下',
    'Authorize & remember for {0}': '許可して {0} 記憶',
    'Authorize for all targets & remember for {0}':
        'すべてのターゲットを許可して {0} 記憶',
    'Authorize this time only': '今回のみ許可',
    Authorize: '許可',
    // admin/account (My account) and common/OwnLoginRequests.svelte
    'My account': '自分のアカウント',
    'Login approvals': 'ログインの承認',
    'login approvals': 'ログインの承認',
    Credentials: '認証情報',
    'Ticket requests': 'チケット申請',
    'Your logins awaiting approval': '承認を待っているあなたのログイン',
    'Nothing is waiting': '待っているものはありません',
    'Could not load the list': '一覧を読み込めませんでした',
    // gateway/ProfileApiTokens.svelte
    'User API': 'ユーザー API',
    Playground: 'プレイグラウンド',
    Schema: 'スキーマ',
    'Admin API': '管理者 API',
    'Pass the token in the': 'トークンは',
    header: 'ヘッダーで渡してください',
    // gateway/ProfileCredentials.svelte
    'Credential management is disabled by your administrator':
        '認証情報の管理は管理者によって無効にされています',
    // gateway/TargetList.svelte
    'More actions for {0}': '{0} のその他の操作',
    'your account': 'あなたのアカウント',
    'Ask an administrator to give {0} a role with the targets you need.':
        '必要なターゲットを含むロールを {0} に割り当てるよう、管理者に依頼してください。',
    Instructions: '接続方法',
    Open: '開く',
    'Open terminal': 'ターミナルを開く',
    'Open desktop': 'デスクトップを開く',
    'Web terminal': 'Web ターミナル',
    'Web desktop': 'Web デスクトップ',
    'Connection instructions': '接続方法',
    'Edit target': 'ターゲットを編集',
    'Connecting to {0}. If this target needs approval, it will start once an administrator approves it.':
        '{0} に接続しています。このターゲットに承認が必要な場合は、管理者が承認した時点で開始されます。',
    Preferences: '環境設定',
    'Open targets in a new tab': 'ターゲットを新しいタブで開く',
    'Managed by the administrator': '管理者が管理',
    'You have created a target, but have no access to it. To get access to targets, both your user and the target have to have the same':
        'ターゲットは作成済みですが、アクセス権がありません。ターゲットにアクセスするには、ユーザーとターゲットの両方に同じ',
    'access role': 'アクセスロール',
    'assigned to them.': 'が割り当てられている必要があります。',
    'This is your': 'ここは',
    "user's homepage": 'ユーザーのホームページです',
    'Targets that your user is allowed to access will appear here.':
        'ユーザーがアクセスを許可されたターゲットがここに表示されます。',
    "You don't have access to any targets yet":
        'アクセスできるターゲットはまだありません',
    'Default action': 'デフォルトの動作',
    // gateway/TicketRequests.svelte
    'Request a role': 'ロールを申請',
    'cannot be requested. Select a role below.':
        'は申請できません。下からロールを選択してください。',
    '{0} cannot be requested.': '{0} は申請できません。',
    'No roles to request': '申請できるロールがありません',
    Ended: '終了',
    Ends: '終了予定',
    'Description (required)': '説明（必須）',
    'Why do you need access?': 'アクセスが必要な理由は？',
    'A description is required for ticket requests.':
        'チケット申請には説明が必要です。',
    'Examples: 30m, 8h, 1d, 2h30m': '例：30m, 8h, 1d, 2h30m',
    'Submit request': '申請を送信',
    'My requests': '自分の申請',
    Activate: '有効化',
    'Show all {0} requests': '{0} 件の申請をすべて表示',
    'No ticket requests yet': 'チケット申請はまだありません',
    '{0} uses left': '残り {0} 回',
    'No active self-service tickets':
        '有効なセルフサービスチケットはありません',
    // gateway/WebDesktop.svelte
    'Exit fullscreen': '全画面表示を終了',
    Fullscreen: '全画面表示',
    Disconnect: '切断',
    // gateway/WebSsh.svelte
    'Zoom out': '縮小',
    'Zoom in': '拡大',
    'Terminal font': 'ターミナルのフォント',
    'Connect from your machine': '自分のマシンから接続',
    'e.g. JetBrainsMono Nerd Font Mono': '例：JetBrainsMono Nerd Font Mono',
    'Name of a monospace font installed on this computer. Leave empty to use the default font. Saved in this browser only.':
        'このコンピューターにインストールされている等幅フォントの名前です。空欄にするとデフォルトのフォントを使用します。このブラウザーにのみ保存されます。',
    'There is currently no trusted {0} key for the SSH server at {1}:{2}. Trust this key?':
        '{1}:{2} の SSH サーバーには、信頼済みの {0} 鍵がまだありません。この鍵を信頼しますか？',
    'Reject and disconnect': '拒否して切断',
    'Accept and connect': '承諾して接続',
    // gateway/WebSshTab.svelte
    'The remote side wants to start a ZMODEM file transfer. Accept?':
        'リモート側が ZMODEM ファイル転送の開始を要求しています。承諾しますか？',
    Accept: '承諾',
    // common/RateLimitInput.svelte
    Unlimited: '無制限',
    'Value must be between {0} {1} and {2} {3}.':
        '{0} {1} から {2} {3} の範囲で指定してください。',
    ' Leave empty for no limit.': '空欄にすると制限なしになります。',
    // common/duration.ts
    seconds: '秒',
    minutes: '分',
    hours: '時間',
    days: '日',
    weeks: '週',
    // common/groups.ts
    Ungrouped: 'グループなし',
    // fork-i18n/dynamic-texts.txt (admin/status/SshAudit.svelte)
    'All activity': 'すべてのアクティビティ',
    Commands: 'コマンド',
    Transfers: '転送',
    Approvals: '承認',
    // gateway/docs/protocolInfo.ts (Markdown, one entry per line)
    'Warpgate ↔ target': 'Warpgate ↔ ターゲット',
    'Warpgate ↔ client': 'Warpgate ↔ クライアント',
    'Supported Warpgate credentials': '使える Warpgate の認証情報',
    "Authenticates with a stored password, Warpgate's managed public key, or an IAM role (EC2 Instance Connect).":
        '保存したパスワード、Warpgate が管理する公開鍵、または IAM ロール（EC2 Instance Connect）で認証します。',
    'Keyboard-interactive prompts from the target are auto-answered empty.':
        'ターゲットからの keyboard-interactive の問い合わせには、自動で空の応答を返します。',
    'Client authenticates with a public key, password or keyboard-interactive (for OTP, SSO and web approval).':
        'クライアントは公開鍵、パスワード、または keyboard-interactive（OTP、SSO、Web 承認用）で認証します。',
    'SSH protocol': 'SSH プロトコル',
    'Only secure kex and encryption is allowed by default.':
        'デフォルトでは、安全な鍵交換（kex）と暗号化だけを許可します。',
    'Per-target `Crypto level`: `Allow legacy algorithms` re-enables DH-group1/14, 3DES, HMAC-SHA1 and RSA-SHA1 for older targets; `Post-quantum key exchange only` restricts key exchange to ML-KEM and sntrup761 hybrids.':
        'ターゲットごとの `Crypto level`：`Allow legacy algorithms` で古いターゲット向けに DH-group1/14、3DES、HMAC-SHA1、RSA-SHA1 を再び有効にし、`Post-quantum key exchange only` で鍵交換を ML-KEM と sntrup761 のハイブリッドに限ります。',
    'Minimum target: any SSH2 server; pre-OpenSSH 6.5 (2014) may require `Allow legacy algorithms`; post-quantum only needs OpenSSH 8.5+.':
        '対応するターゲット：SSH2 サーバーならどれでも使えます。OpenSSH 6.5（2014 年）より前のものは `Allow legacy algorithms` が必要な場合があります。耐量子のみには OpenSSH 8.5 以上が必要です。',
    'SSO (browser approval)': 'SSO（ブラウザーでの承認）',
    Ticket: 'チケット',
    'No credential injection.': '認証情報の付与は行いません。',
    'Basic credentials embedded in the target URL are forwarded as-is.':
        'ターゲットの URL に含まれる Basic 認証の情報は、そのまま転送します。',
    'Warpgate adds `X-Warpgate-Username`, `X-Warpgate-Authentication-Type` and `X-Forwarded-*`.':
        'Warpgate は `X-Warpgate-Username`、`X-Warpgate-Authentication-Type`、`X-Forwarded-*` を付け加えます。',
    'TLS at target is optional.': 'ターゲット側の TLS は任意です。',
    'Warpgate requires TLS from the client and sets HSTS.':
        'Warpgate はクライアントに TLS を求め、HSTS を設定します。',
    'Target selection: through the menu, `?warpgate-target=<name>` or a subdomain bound in the target options.':
        'ターゲットの選び方：メニュー、`?warpgate-target=<name>`、またはターゲットのオプションで割り当てたサブドメインで選びます。',
    'HTTP protocol': 'HTTP プロトコル',
    'HTTP/1.1 and HTTP/2': 'HTTP/1.1 と HTTP/2',
    'HTTP/3 is not supported.': 'HTTP/3 には対応していません。',
    Recording: '録画',
    "Each request is one line: time, method, path and query, request headers, the first 64 KiB of the request body, and the response's status, `Content-Type` and length.":
        '1 リクエストを 1 行に記録します：時刻、メソッド、パスとクエリ、リクエストのヘッダー、リクエストの本体の先頭 64 KiB、応答のステータス・`Content-Type`・長さ。',
    'Not recorded: response bodies, WebSocket frames (a WebSocket is its upgrade request only), the values of `Cookie`, `Authorization` and `X-Warpgate-*`, and the value of `warpgate-ticket` in the query.':
        '記録しないもの：応答の本体、WebSocket のフレーム（WebSocket はアップグレードのリクエストだけ）、`Cookie`・`Authorization`・`X-Warpgate-*` の値、クエリの `warpgate-ticket` の値。',
    'Registered secret values are masked, also as a form, a URL or a JSON string writes them.':
        '登録したシークレットの値はマスクします。フォーム、URL、JSON の文字列に書かれた形も対象です。',
    'A body is shown as text when it is UTF-8, otherwise as base64. A cut body is marked, with its full length.':
        '本体は UTF-8 なら文字として、そうでなければ base64 で表示します。途中で切った本体には、その印と全体の長さが付きます。',
    'While 64 requests on one node have their body copied, another request with a body is refused with 503. Any request is refused with 503 while 256 requests on one node wait for their line to be written.':
        '1 つのノードで 64 件のリクエストの本体を写している間は、本体のある別のリクエストを 503 で断ります。1 つのノードで 256 件のリクエストの行を書き終えていない間は、どのリクエストも 503 で断ります。',
    'API token': 'API トークン',
    'Warpgate authenticates against the target using `caching_sha2_password`, `sha256_password` or `mysql_native_password`.':
        'Warpgate は `caching_sha2_password`、`sha256_password`、または `mysql_native_password` でターゲットに認証します。',
    'Warpgate requires TLS from the client.':
        'Warpgate はクライアントに TLS を求めます。',
    'Client authenticates using cleartext password (must be explicitly enabled) over mandatory TLS.':
        'クライアントは、必須の TLS の上で平文のパスワードを使って認証します（明示的に有効にする必要があります）。',
    'The client must support the `mysql_clear_password` plugin (for `caching_sha2_password` auth).':
        'クライアントは `mysql_clear_password` プラグインに対応している必要があります（`caching_sha2_password` の認証用）。',
    'MySQL protocol': 'MySQL プロトコル',
    'Warpgate advertises itself as `8.0.3-Warpgate` (configurable).':
        'Warpgate は自身を `8.0.3-Warpgate` として名乗ります（設定で変更できます）。',
    'Minimum target: MySQL 5.x+ or MariaDB 10.x+.':
        '対応するターゲット：MySQL 5.x 以降、または MariaDB 10.x 以降。',
    'Warpgate will emulate MySQL protocol capabilities missing at the target: `DEPRECATE_EOF`, `SESSION_TRACK`, `CONNECT_WITH_DB`.':
        'ターゲットにない MySQL プロトコルの機能は Warpgate が代わりに扱います：`DEPRECATE_EOF`、`SESSION_TRACK`、`CONNECT_WITH_DB`。',
    'Authenticates with a stored password or an IAM role (RDS auth token).':
        '保存したパスワード、または IAM ロール（RDS の認証トークン）で認証します。',
    'Auth methods: cleartext, MD5 or SCRAM (SASL).':
        '認証方式：平文、MD5、または SCRAM（SASL）。',
    'Client authenticates using cleartext password over the mandatory TLS.':
        'クライアントは、必須の TLS の上で平文のパスワードを使って認証します。',
    'PostgreSQL protocol': 'PostgreSQL プロトコル',
    'Wire protocol 3.0 and 3.2 (configurable).':
        '通信プロトコル 3.0 と 3.2（設定で変更できます）。',
    'Minimum target: PostgreSQL 7.4+':
        '対応するターゲット：PostgreSQL 7.4 以降',
    'Warpgate will translate between protocol versions 3.0 and 3.2 in case of a mismatch.':
        'プロトコルのバージョンが合わないときは、Warpgate が 3.0 と 3.2 の間で変換します。',
    'Web approval (browser link prompt)':
        'Web 承認（ブラウザーで開くリンクの案内）',
    'Authenticates to the cluster with a client certificate (mTLS), a bearer token, or an IAM role (EKS token).':
        'クライアント証明書（mTLS）、Bearer トークン、または IAM ロール（EKS トークン）でクラスターに認証します。',
    'Client authenticates with a Warpgate-issued client certificate, a Warpgate API token, or an SSO/OIDC id-token (via kubelogin).':
        'クライアントは、Warpgate が発行したクライアント証明書、Warpgate の API トークン、または SSO/OIDC の ID トークン（kubelogin 経由）で認証します。',
    'Kubernetes protocol': 'Kubernetes プロトコル',
    'WebSocket/SPDY `exec`/`attach`/`port-forward` streams are supported.':
        'WebSocket/SPDY による `exec`/`attach`/`port-forward` のストリームに対応しています。',
    'Protobuf streams are not supported.':
        'Protobuf のストリームには対応していません。',
    'Client certificate': 'クライアント証明書',
    'Warpgate API token as bearer token':
        'Bearer トークンとしての Warpgate API トークン',
    'Web approval': 'Web 承認',
    'Authenticates over CredSSP/NLA with a username and password.':
        'CredSSP/NLA で、ユーザー名とパスワードを使って認証します。',
    'TLS at target is required.': 'ターゲット側の TLS は必須です。',
    '`Verify TLS certificate` is off by default (RDP servers commonly self-sign)':
        '`Verify TLS certificate` はデフォルトでオフです（RDP サーバーは自己署名の証明書を使うことが多いため）',
    'The client connects over NLA/CredSSP.':
        'クライアントは NLA/CredSSP で接続します。',
    'Authentication always starts with a password, other credentials (OTP / web approval) are then collected over a visual UI.':
        '認証は必ずパスワードから始まり、ほかの認証情報（OTP や Web 承認）はその後に画面上で受け付けます。',
    'RDP protocol': 'RDP プロトコル',
    'CredSSP/NLA logon': 'CredSSP/NLA によるログオン',
    'Legacy Standard RDP Security is not supported':
        '従来の Standard RDP Security には対応していません',
    'Minimum target: Windows Server 2008 (or any NLA/CredSSP enabled server with TLS support, e.g. xrdp)':
        '対応するターゲット：Windows Server 2008 以降（または NLA/CredSSP が有効で TLS に対応したサーバー。例：xrdp）',
    'Authentication with or without a password.':
        'パスワードありでもなしでも認証できます。',
    'No TLS support.': 'TLS には対応していません。',
    'Mandatory TLS via VeNCrypt (X509Plain) unless Apple-DH authentication is enabled.':
        'Apple-DH 認証を有効にしていない限り、VeNCrypt（X509Plain）による TLS が必須です。',
    'Optional Apple-DH (ARD) auth does not support TLS and must be enabled in the config file.':
        '任意の Apple-DH（ARD）認証は TLS に対応しておらず、設定ファイルで有効にする必要があります。',
    'VNC protocol': 'VNC プロトコル',
    'RFB 003.008 to the viewer.': 'ビューアーとは RFB 003.008 で通信します。',
    'Plain `None` and legacy `VncAuth` schemes are not supported.':
        '暗号化なしの `None` と、従来の `VncAuth` 方式には対応していません。',
    'macOS built-in Screen Sharing client is not supported.':
        'macOS 標準の画面共有クライアントには対応していません。',
    'Minimum target: RFB 3.3+ (e.g. TigerVNC, RealVNC, TightVNC, x11vnc).':
        '対応するターゲット：RFB 3.3 以降（例：TigerVNC、RealVNC、TightVNC、x11vnc）。',

    // Punctuation left after an inline element
    '.': '。',
    ',': '、',
    '?': '？',
    ').': '）。',
    commands: 'コマンド',
    '{0} command{1}. Roles without "any command" can run them.':
        '{0} 個。「任意のコマンド」のないロールが実行できます。',
    'Add a command': 'コマンドを追加',
    'Command line': 'コマンドライン',
    'No role': 'ロールなし',
    'No target': 'ターゲットなし',
    'No commands registered': '登録されたコマンドはありません',
    'add a command': 'コマンドを追加',
    'Create command': 'コマンドを作成',
    command: 'コマンド',
    Program: 'プログラム',
    Arguments: '引数',
    'Parameters (one name = type per line)': 'パラメータ（1 行に 名前 = 型）',
    'Command line sent': '送るコマンドライン',
    'Roles with this command': 'このコマンドを含むロール',
    'No role has this command': 'このコマンドを含むロールはありません',
    'All targets': 'すべてのターゲット',
    'With no target selected, this command runs nowhere.':
        'ターゲットを 1 つも選ばないと、このコマンドはどのターゲットでも動きません。',
    'No SSH targets': 'SSH のターゲットはありません',
    'Delete command {0}?': 'コマンド {0} を削除しますか？',
    Export: 'エクスポート',
    // admin/config/ImportCommands.svelte
    'import commands': 'コマンドをインポート',
    'You have no permission to edit roles.':
        'ロールを編集する権限がありません。',
    'No file selected': 'ファイルが選ばれていません',
    'Choose a file': 'ファイルを選ぶ',
    'The file is larger than 1 MiB': 'ファイルが 1 MiB を超えています',
    'The commands changed since the preview. Choose the file again.':
        '確認のあとでコマンドが変わりました。ファイルを選び直してください。',
    'Imported: {0} created, {1} updated':
        'インポートしました：作成 {0} 個、更新 {1} 個',
    '{0} new, {1} changed, {2} unchanged, {3} refused':
        '新規 {0} 個、変更あり {1} 個、変更なし {2} 個、断られたもの {3} 個',
    Refused: '断られたもの',
    New: '新規',
    Parameters: 'パラメータ',
    // admin/config/commandParams.ts
    '{0}: a systemd unit name': '{0}：systemd のユニット名',
    '{0}: a systemd service, NAME.service':
        '{0}：systemd のサービス（NAME.service）',
    '{0}: a Debian package name': '{0}：Debian のパッケージ名',
    '{0}: a container name': '{0}：コンテナ名',
    '{0}: one of {1}': '{0}：{1} のどれか',
    '{0}: an integer from {1} to {2}': '{0}：{1} から {2} までの整数',
    '{0}: a path under {1}': '{0}：{1} の下のパス',
    '{0}: a duration up to {1}': '{0}：{1} までの期間',
    ', ': '、',
    Add: '追加',
    "Any command on this role's targets":
        'このロールのターゲットで任意のコマンド',
    'No commands registered. Without any, this role allows nothing on its targets.':
        '登録されたコマンドがありません。このままでは、このロールのターゲットで何も実行できません。',
    'Do not mask secrets in output': '出力の秘密情報をマスクしない',
    'Save commands': 'コマンドを保存',
    'Unsaved: {0} to add, {1} to remove': '未保存：{0} 個を追加、{1} 個を外す',
    // admin/config/ItemPicker.svelte
    'Select all shown': '表示中をすべて選ぶ',
    'Clear all shown': '表示中をすべて外す',
    '{0} of {1} selected, {2} shown': '{1} 個のうち {0} 個を選択、{2} 個を表示',
    'Selected only': '選択中だけ表示',
    'Heavy role': '重いロール',
    'Always on with any command or unmasked secrets':
        '任意のコマンドかマスクなしの間は常にオン',
    // gateway/docs/protocolInfo.ts: recording-encryption
    'What is encrypted': '暗号化するもの',
    'With encryption on, every file of a new recording (terminal, port-forward traffic, desktop, Kubernetes, HTTP) is stored as a tar archive of age files encrypted to each registered key. Either private key reads it.':
        '暗号化を有効にすると、新しい録画のファイル（端末、ポートフォワードの通信、デスクトップ、Kubernetes、HTTP）はすべて、登録した各鍵あてに暗号化した age のファイルを tar にまとめた形で保存します。どちらの秘密鍵でも読めます。',
    'Warpgate holds only the public keys and cannot read a finished recording. What is encrypted is what would have been written: secret masking happens first.':
        'Warpgate が持つのは公開鍵だけなので、書き終えた録画を読めません。暗号化するのは、書くはずだった内容です。シークレットのマスクは暗号化の前に行います。',
    "The audit log, other logs and the session list are not encrypted. A recording's description (for a port forward, its host and port) stays readable.":
        '監査ログ、ほかのログ、セッションの一覧は暗号化しません。録画の説明（ポートフォワードでは宛先のホストとポート）は読めるままです。',
    'With no key registered, or encryption off, recordings are written unencrypted as before.':
        '鍵が登録されていないとき、または暗号化が無効のときは、これまでどおり暗号化せずに録画します。',
    'Administrators register up to two public keys under Config → Recording encryption; the second is a spare in case a private key is lost.':
        '管理者は「設定 → Recording encryption」で公開鍵を 2 つまで登録します。2 つ目は、秘密鍵をなくしたときの予備です。',
    'The key type is age X25519: public keys look like `age1…`. Post-quantum, SSH and other key types are refused.':
        '鍵の種類は age の X25519 で、公開鍵は `age1…` の形です。耐量子の鍵、SSH の鍵、ほかの種類の鍵は受け付けません。',
    'This key type is not post-quantum. A post-quantum key type is planned.':
        'この種類の鍵は耐量子ではありません。耐量子の鍵の種類は、今後追加する予定です。',
    'Create the key pair away from Warpgate with your own age tool, and register only the public key. The current official `age-keygen` makes post-quantum keys by default; `age-keygen -pq=false -o key.txt` makes an X25519 key pair.':
        '鍵の組は、お使いの age のツールで Warpgate の外で作り、公開鍵だけを登録してください。今の公式の `age-keygen` は、既定では耐量子の鍵を作ります。X25519 の鍵の組は `age-keygen -pq=false -o key.txt` で作ります。',
    "The fingerprint is the SHA-256 of the public key text: `printf %s 'age1…' | sha256sum`. Each recording keeps the fingerprints it was encrypted to.":
        "フィンガープリントは公開鍵の文字列の SHA-256 です：`printf %s 'age1…' | sha256sum`。録画ごとに、暗号化した鍵のフィンガープリントを残します。",
    'A recording keeps the keys it started with. A key change applies to recordings started later: in an SSH session, a channel opened after the change uses the new keys.':
        '録画は、始まったときの鍵を最後まで使います。鍵の変更は、その後に始まる録画から効きます。SSH のセッションでは、変更の後に開いたチャンネルが新しい鍵を使います。',
    'Every change to the keys or to the switch is in the audit log.':
        '鍵と有効・無効の変更は、すべて監査ログに残ります。',
    'Never recorded in the clear': '平文では録画しない',
    'With encryption on, a session whose recording cannot start encrypted (no key, a bad key, storage that cannot be written) is refused.':
        '暗号化が有効なとき、暗号化した録画を始められないセッション（鍵がない、鍵が壊れている、保存先に書けないなど）は拒否します。',
    'SSH and Web SSH also end a session whose recording fails to write later.':
        'SSH と Web SSH では、録画の書き込みが後で失敗したときも、そのセッションを終えます。',
    'Known limit: RDP, VNC, web desktop, Kubernetes and HTTP keep a session going after a later write failure, unrecorded, as they do without encryption. Nothing is written in the clear.':
        '既知の制限：RDP、VNC、Web デスクトップ、Kubernetes、HTTP では、後で書き込みに失敗したとき、暗号化しないときと同じく、録画せずにセッションを続けます。平文を書くことはありません。',
    'Live view': 'ライブ表示',
    'A running encrypted recording can be watched from the moment you open it. Nothing earlier is shown: a terminal starts blank.':
        '録画中の暗号化した録画は、開いた時点から見られます。それより前は表示しません。端末は空の画面から始まります。',
    'A finished encrypted recording cannot be played in the admin UI. Download its files and decrypt them yourself.':
        '終わった暗号化の録画は、管理画面では再生できません。ファイルをダウンロードして、ご自身で復号してください。',
    'Reading a recording': '録画の読み方',
    "Each file downloads from the recording's page as one tar archive, named after the recording and the file (for example `ID.data.ndjson.tar`). It holds the file in segments of about a minute, `data.ndjson.00000001.age`, `data.ndjson.00000002.age` and so on, each an age file. The first one is empty.":
        '録画のページから、ファイルごとに 1 つの tar をダウンロードします。名前は録画とファイルの名前です（例：`ID.data.ndjson.tar`）。中身は、ファイルをおよそ 1 分ごとに区切ったセグメント `data.ndjson.00000001.age`、`data.ndjson.00000002.age` …で、それぞれが age のファイルです。最初のセグメントは空です。',
    'On your own machine, unpack it into an empty folder: `mkdir data && tar -xf ID.data.ndjson.tar -C data`.':
        'ご自身のマシンで、空のフォルダーに展開します：`mkdir data && tar -xf ID.data.ndjson.tar -C data`。',
    'Decrypt the segments in order with your key and join them into one file: `for f in data/*.age; do age -d -i key.txt "$f" || break; done > data.ndjson`.':
        'セグメントを順にご自身の鍵で復号し、1 つのファイルにつなぎます：`for f in data/*.age; do age -d -i key.txt "$f" || break; done > data.ndjson`。',
    'If a segment does not decrypt, the loop stops there and age prints the error. Everything before that segment is complete.':
        '復号できないセグメントがあると、そこでループが止まり、age がエラーを出します。そのセグメントより前の部分は完全です。',
    '`warpgate-recording text data.ndjson` prints a terminal recording as plain text, with control sequences removed. `warpgate-recording replay data.ndjson` replays it with the original timing. Both read decrypted files only (several in order, if given) and never handle a key.':
        '`warpgate-recording text data.ndjson` は、端末の録画を制御シーケンスを取り除いた文字だけで表示します。`warpgate-recording replay data.ndjson` は、録画の時間どおりに再生します。どちらも復号したファイルだけを読み（複数渡せば順につなぎます）、鍵は扱いません。',
    'Build the command from the Warpgate source: `cargo build --release -p warpgate-recording-tool`.':
        'このコマンドは Warpgate のソースからビルドします：`cargo build --release -p warpgate-recording-tool`。',
    'A traffic recording decrypts to a pcap file for Wireshark.':
        '通信の録画は、復号すると Wireshark で読める pcap ファイルになります。',
    'If Warpgate stops abruptly': 'Warpgate が急に止まったとき',
    'Each segment is written as soon as it is closed: after about a minute, or sooner once it reaches 1 MiB on a busy file. A normal end or a service stop writes the last segment and ends the archive.':
        'セグメントは、閉じたときにすぐ書きます。閉じるのはおよそ 1 分ごとで、通信の多いファイルでは 1 MiB に達したときにも閉じます。録画が普通に終わったときとサービスを止めたときは、最後のセグメントまで書いて tar を閉じます。',
    'If the process is killed, the segment still open is lost: up to about a minute of each file. tar may report an unexpected end of the archive; the complete segments unpack and decrypt as usual.':
        'プロセスが強制終了したときは、閉じていなかったセグメント（各ファイルの最後のおよそ 1 分）を失います。tar が途中で終わっているというエラーを出すことがありますが、完全なセグメントはいつもどおり展開して復号できます。',
    'Before turning it on': '有効にする前に',
    'The encryption library (Rust `age` 0.13) labels itself beta.':
        '暗号化のライブラリ（Rust の `age` 0.13）は自身をベータ版としています。',
    'The official age v1.4.0 warns about any use of keys that are not post-quantum, including these.':
        '公式の age v1.4.0 は、耐量子でない鍵を使うと警告を出します。この鍵も対象です。',
    'Check that your own tool decrypts the sample files in `tests/recording-encryption-sample` of the Warpgate source before turning encryption on.':
        '暗号化を有効にする前に、Warpgate のソースの `tests/recording-encryption-sample` にある見本のファイルを、お使いのツールで復号できることを確かめてください。',
}

export default ja
