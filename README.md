# windows-homelab-iac

## 前提

- WSL から `powershell.exe` を呼び出して Windows Defender Firewall を操作します。
- Windows 側で管理者権限の PowerShell 実行が必要です。
- 管理対象は受信ルールのうち `DisplayName` が `WHI-` で始まるもののみです。

## セットアップ

1. WSL 上でこのリポジトリに移動します。
2. `config/firewall.desired.json` を編集します（`rules` 配列、必須キー固定）。
3. Windows 側で `NetSecurity` モジュールが利用可能であることを確認します。

## 設定ファイル

truth source は `config/firewall.desired.json` です。  
各ルールは以下の必須キーを持ちます。

- `name` (`WHI-` prefix 必須)
- `direction` (`Inbound` のみ)
- `action` (`Allow` のみ)
- `protocol` (`TCP` のみ)
- `localPort` (単一整数)
- `remoteAddresses` (IPv4 CIDR 文字列配列のみ)
- `profile` (`Domain` / `Private` / `Public` の単一値)

## ルール詳細（例）

`config/firewall.desired.json` の初期例は次の2ルールです。

- `WHI-Tailscale-SSH`
  - 目的: Tailscale 経由での SSH（TCP/22）受信のみを許可します。
  - `remoteAddresses`: `100.64.0.0/10` のみ許可（Tailscale の CGNAT アドレス帯を想定）
  - `profile`: `Private` のみを対象（Public では開けません）
- `WHI-Tailscale-RDP`
  - 目的: Tailscale 経由での RDP（TCP/3389）受信のみを許可します。
  - `remoteAddresses`: `100.64.0.0/10` のみ許可
  - `profile`: `Private` のみを対象

## コマンド

- 差分確認（変更なし）: `make plan`
- 適用（desiredへ収束）: `make apply`
- 管理対象削除（`WHI-`のみ）: `make destroy`

## plan / apply / destroy の挙動

- `plan`
  - `CREATE` / `UPDATE` / `DELETE` / `NO CHANGES` を人間可読で表示します。
  - 変更は行いません。
- `apply`
  - `desired` と `current` の差分を適用して収束させます。
  - 連続実行時に差分がなければ `NO CHANGES` になります。
- `destroy`
  - `WHI-` prefix の受信ルールのみ削除します。
  - 対象がなければ `NO TARGETS` を表示します。

## 差分の読み方

- `CREATE`: desired に存在し current にない
- `UPDATE`: 比較対象項目が不一致
- `DELETE`: current に存在し desired にない
- `NO CHANGES`: 比較対象項目が一致

比較対象項目は `direction/action/protocol/localPort/remoteAddresses/profile` です。  
`remoteAddresses` はトリム・重複排除・ソートで正規化し、順序差は差分にしません。

## 失敗時（停止条件の典型例）

- `NetSecurity` モジュールが利用不可
- `powershell.exe` 実行制限で起動不可
- 管理対象で同名ルールが複数存在
- `remoteAddresses` に `Any` / `LocalSubnet` / IPv6 / 非IPv4 CIDR が含まれる
- `localPort` が `Any` / 範囲 / 複数 / 非整数
- `profile` が複数値

## セキュリティ注意

- Tailscale 内利用を前提にしてください。
- Public への不要な公開は推奨しません。
- `WHI-` prefix 以外のルールは更新・削除しません。
