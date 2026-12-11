# win-pc-mcp

Tailscale Funnel と Windows 11 の `sudo` を使って、Web版 LLM クライアント等から自分の Windows PC や SSH 先マシンを操作するための MCP サーバーです。
普段の作業用に作ったものですが、同じ構成を組みたい人の参考になればと思い置いておきます。

## コンセプト

- ポート開放やクラウド中継サーバーなしで、Tailscale Funnel 経由の HTTPS エンドポイントをローカル PC に直接立てる
- 秘密トークン付き URL パスとローカル待ち受け (`127.0.0.1:8765`) によるアクセス制御
- 常駐 PowerShell / SSH セッション、非同期バックグラウンドジョブ、複数コマンド並列実行、長出力の自動省略と行範囲復元、ファイル編集時の自動スナップショット退避とロールバック
- `~/.ssh/config` のホスト一覧取得、複数ホスト並列実行、GPU ステータス確認、簡易 GPU ジョブキュー

## 構成ファイル

- `server.py`: MCP サーバー本体
- `v3_extensions.py`: 環境プロファイル、常駐 SSH プール、GPU ジョブキュー拡張
- `tui_dashboard.py`: 稼働状況表示用 TUI
- `start_mcp.bat`: `.venv` 自動構築と Tailscale Funnel 起動・終了時クリーンアップ用ランチャー
- `requirements.txt`: Python 依存パッケージ (`fastmcp`, `uvicorn`)

## 事前準備

1. Python 3.10 以上
2. Tailscale for Windows が起動・ログイン済みであること
3. Tailscale 管理画面で MagicDNS と HTTPS Certificates を有効化
4. 管理者コマンド実行を使う場合、Windows 11 の設定から `sudo` を有効化 (構成は `disableInput` または `normal`)

## 使い方

1. `start_mcp.bat` を実行する
2. 表示・クリップボードコピーされた `https://<host>.<tailnet>.ts.net/mcp/<token>` を MCP クライアントに登録する
3. 終了時はコンソールで `Ctrl+C` を押す (Tailscale Funnel も自動停止します)

## 注意

- `.mcp_secret` と生成された URL はパスワード相当のため共有しないでください。再発行したい場合は `.mcp_secret` を削除して再起動します。
