# YuCe 0.3.4 操作ガイド

[English](README.md) · [简体中文](README.zh-CN.md)

## バイナリ配布版を使う

展開したディレクトリで、Linux と macOS では `./yuce --version`、Windows PowerShell では `.\yuce.exe --version` を実行します。
日本語・英語・中国語のガイドと[制約](LIMITATIONS.md)はオフラインで読めます。サンプルログ、実行例、他のディレクトリへのリンク先は
[同じバージョンのソースツリー](https://github.com/OrganeticSphere/yuce)にあります。

## 根拠の撤回後に結論を再確認する

YuCe は、どの結論がどの引用に依存するかを記録します。根拠が撤回されたら、再確認が必要な結論を追跡できます。
結論の真偽や、申告されていない依存関係は判定しません。

YuCe 0.3.4 の `yuce` コマンドを PATH に追加し、ソースのルートで次の例を実行してください。合成データを使った読み取り専用の例です。

```sh
yuce audit-snapshot --wal crates/sbgk-core/tests/data/audit_snapshot_reg05/s_post.wal --target "@af21e030ff8d0d42" --max-records 16 --max-bytes 65536
```

`cone_prov.records` で ID が `af21e030ff8d0d42` から始まる結論を探すと、`grounded: false` と表示されます。
ファイル名を `s_pre.wal` に変えると、同じ結論が `grounded: true` になります。根拠を撤回した後も、以前の判断は履歴に残ります。

- `audit-snapshot/1` は検証済みの同一時点の `active_claims`、`weakened`、`fallen`、`cone_prov` を返します。
  代替根拠が残る結論は、根拠の一部を失っても有効な場合があります。要約で引用にたどる経路は有効なものに限られます。
- `--target` は繰り返し指定できます。完全な ID または `@` と一意な小文字の十六進数 16 桁を指定します。省略すると全体を取得します。
  大きなログでは対象を絞り、`--max-records` と `--max-bytes` を設定してください。上限を超えると `SNAPSHOT_LIMIT_EXCEEDED` が返り、部分的なデータは返りません。対象指定は `cone_prov` にのみ適用されます。`--max-records` はその中のレコード数を、`--max-bytes` はスナップショット全体のサイズを制限します。`active_claims`、`weakened`、`fallen` はログ全体を対象とし、他の ID が含まれることがあります。
- 操作の直前に前回の値を `--expect-run-id` と `--expect-wal-head` に指定して読み直してください。
  `HEAD_MISMATCH` や `RUN_ID_MISMATCH` などのエラーが出たら操作を止めます。確認後にログが変わる可能性はアプリケーション側で扱います。
- MCP の `audit_snapshot` では `targets`、`expect_run_id`、`expect_wal_head`、`max_records`、`max_bytes` が使えます。
  `audit_more` は元の読み取り結果の続きです。最新の状態を確認するには再取得してください。
  [Python クライアント](clients/python/README.md) では `snapshot()` と状態を指定できる `record()` が使えます。

`SUMMARIZE` では、タスクに表示された有効な観察レコードの ID を直接参照してください。結論が他の結論を通じて根拠を持つ場合でも、`v2.3.1` のようなバージョン番号を要約に含めると、中間の結論だけを参照した回答は `NO_EVIDENCE` になることがあります。識別子を含む観察レコードを参照してください。

撤回した観察の引用はスナップショットと既定の単一レコード表示で非表示になります。元のログ、コピー、言い換えには内容が残る可能性があります。
ログの独立検証には [yuce-verify 0.3.4](verifier/yuce-verify/README.md) を利用できます。[制約](LIMITATIONS.md)もご覧ください。
