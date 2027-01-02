# SecuLens

[English](README.md) | [日本語](README.jp.md)

SPDX・CycloneDX（JSON形式）のSBOMから、顧客への報告やチーム内レビューに使える日本語または英語のWordレポートを作成します。依存関係をOSVの脆弱性情報と照合し、ライセンスポリシーの確認結果と判定根拠（使用したSBOMと脆弱性データのSHA-256など）をJSONでも出力できます。

[![サンプルSBOMから生成した日本語Wordレポートの1ページ目](https://raw.githubusercontent.com/masahiroid/seculens/main/samples/preview-ja.png)](https://github.com/masahiroid/seculens/blob/main/samples/report-ja.docx)

**インストール前に確認できるサンプル：** 入力SBOM [`examples/cyclonedx.json`](https://github.com/masahiroid/seculens/blob/main/examples/cyclonedx.json) → Wordレポート [`samples/report-ja.docx`](https://github.com/masahiroid/seculens/blob/main/samples/report-ja.docx)、JSON [`samples/report-ja.json`](https://github.com/masahiroid/seculens/blob/main/samples/report-ja.json)。顧客名と対象名は架空で、[`examples/database.json`](https://github.com/masahiroid/seculens/blob/main/examples/database.json) の脆弱性情報は説明用の合成データです。下の最短手順のコマンドで生成しています。

検出結果は確認のための根拠であり、安全性や法令遵守を保証するものではありません。

## AIセキュリティ：不可視文字・隠しプロンプト検査

SBOMや外部API、AIモデルを必要とせず、ローカルのGitチェックアウトを検査します。

```sh
npx seculens prompt-scan . --fail-on-findings
```

Unicode Tags、ゼロ幅文字、双方向制御文字、連続または不自然な位置の異体字セレクタ、命令文に似たHTMLコメント（英語・日本語のヒューリスティック）を検出します。JSONには検出ルール、リスク、行・列（1始まり・UTF-16）、コードポイントを記録します。コメントの本文は出力しません。人間による確認時だけ `--show-decoded-tags` でASCIIタグの短い復号プレビューを表示できます。ファイル名や復号内容は信頼できないデータとして扱ってください。

CIの終了コードは、0＝検査完了（フラグ指定時は高・中リスクなし）、1＝`--fail-on-findings` 指定時に高・中リスクあり、2＝検査範囲の不足またはエラーです。一般的な依存・ビルドディレクトリ（`skipped.excludedPaths` に記録）、シンボリックリンク、NULを含むバイナリと推定されるファイルを除外し、テキストと推定されるファイル内のNUL、1 MiB超や非対応エンコーディングは未検査として報告します。対象はローカルのUTF-8テキストで、GitHubのIssue・PRコメントは取得しません。絵文字や、ペルシャ語・ヒンディー語などの表記に必要な結合文字は報告しません。それ以外の正常な文字は低リスク、AIエージェント宛ての正当なコメントは中リスクの候補になることがあり、攻撃の成立や不在を保証するものではありません。

ライブラリAPI: `scanPromptText(text, file?)` / `scanPromptDirectory(directory)`。MCP: `seculens_prompt_scan`（`{"directory":"."}`、復号内容なし）。既存SBOMレポートのスキーマは変更していません。

## 最短手順：サンプルSBOMから日本語Wordレポートを作る

Node.js 22.12以降が必要です。サンプルのSBOM、脆弱性データベース、ライセンスポリシーはnpmパッケージに同梱されています。

```sh
mkdir seculens-demo && cd seculens-demo
npm install seculens
npx seculens scan node_modules/seculens/examples/cyclonedx.json \
  --db node_modules/seculens/examples/database.json \
  --policy node_modules/seculens/examples/policy.json \
  --customer "Sample Customer Inc." --target "Demo Storefront" \
  --lang ja --report-style customer --output reports/sample
```

`reports/sample/report.docx`（日本語Wordレポート）と`reports/sample/report.json`（検出結果と根拠）が作成され、入力の`sbom.json`と`database.json`の写しも保存されます。`--db`で同梱のサンプルデータを指定しているため、ネットワークには接続しません。自分のSBOMを検査するときは`--db …`の代わりに`--fetch-osv`を指定すると最新のOSV情報を取得します。この場合はネットワーク接続が必要で、パッケージ名とエコシステムを`api.osv.dev`へ送信します。`--lang ja`を省くと英語のレポートになります。

## ほかの実装と詳しい使い方

- **Python版：** [PyPI](https://pypi.org/project/seculens/)から`python -m pip install seculens`。[Python版README](https://github.com/masahiroid/seculens-python/blob/main/README.jp.md)を参照してください。
- **PHP版：** [Packagist](https://packagist.org/packages/masahiroid/seculens)から`composer require --dev masahiroid/seculens`。[PHP版README](https://github.com/masahiroid/seculens-php/blob/main/README.jp.md)を参照してください。
- **実演記事：** Zennの[npm・pip・Composerで始めるSecuLens](https://zenn.dev/masahiroid/articles/seculens-evidence-and-rescan)で、レポートの読み方から修正・再検査までを紹介しています。
- **製品ページ：** [TIPのSecuLens紹介ページ](https://tip.co.jp/seculens/)。
- **VS Code：** エディター上でSBOMを確認するなら[SBOM Vulnerability Scanner](https://marketplace.visualstudio.com/items?itemName=masahirocom.sbom-vulnerability-scanner)、CIや定期実行でレポートを作るならSecuLensが向いています。

3つの実装はレポートのスキーマが共通で、同じSBOMに対する脆弱性とライセンスの検出結果は一致します。ソースコードの検査はそれぞれの言語が対象です。

## インストール

Node.js 22.12以降とnpmが必要です。

```sh
npm install -g seculens
seculens --help
```

配布アーカイブは[GitHub Releases](https://github.com/masahiroid/seculens/releases)からも取得できます。

## 対話ウィザード

引数なしで起動すると設定ウィザードが始まります。既定の言語は英語です。言語選択でEnterを押すと英語、`ja`を入力すると日本語になり、選択した言語をWordレポートにも使います。

```sh
seculens
# 日本語で直接開始
seculens wizard --lang ja
```

既存SBOMの検査またはSBOM生成を選び、パスとオプションを入力します。検査ではローカルOSVデータベースまたはOSVからの取得、任意のライセンスポリシーとソースフォルダー、顧客名・対象名・作成者、レポート形式、出力先、検出時の終了方針を設定します。ウィザードでは顧客提出用レポートが既定です。

最後に設定を確認して開始します。入力終了（EOF）や最後の確認で`n`を選ぶと中止し、Ctrl+Cでも中断できます。OSVへ送信する情報は実行前に表示します。相対パスは現在の作業フォルダーを基準に指定してください。従来の`scan`／`sbom`コマンドも使えます。

## 既存SBOMの検査

保存済みOSV JSONデータベースによるオフライン検査：

```sh
seculens scan sbom.json --db database.json --policy policy.json \
  --customer 'サンプル顧客' --lang ja --output reports
```

脆弱性情報の候補を取得し、ローカルで照合：

```sh
seculens scan sbom.json --fetch-osv --policy policy.json --output reports
```

`--fetch-osv`はパッケージ名とエコシステムを`api.osv.dev`に送信します。バージョンの照合はSecuLens内で行います。ソースコードやSBOM全体は送信しません。このモードにはネットワーク接続が必要で、通信失敗時は検査を停止します。`--db`モードではネットワーク接続を使いません。

検査ごとに`report.json`、`report.docx`、元の`sbom.json`、`database.json`を保存します。レポートにはSBOMとデータベースのSHA-256ハッシュを記録し、根拠を保存・再利用できます。同じスナップショットで照合結果を再現できますが、レポートの日時とDOCXのメタデータは異なる場合があります。

## ロックファイル整合性とクールオフ

検査のたびに、`--source`のディレクトリ（指定がなければSBOMと同じディレクトリ）にある`package-lock.json`と`composer.lock`を読み込み、次を報告します。

- `SC-INSECURE-REGISTRY-URL`: `http://`で取得・ダウンロードされるパッケージ。
- `SC-INTEGRITY-MISMATCH`: `package-lock.json`の`integrity`値が、同じ名前・バージョン・アルゴリズムのSBOMハッシュのどれとも一致しない。SBOMの16進ハッシュは、npmと同じbase64に変換して比較します。

ロックファイルがない、または読み込めない場合は対象外です。このチェックはネットワークを使いません。

```sh
seculens scan sbom.json --db database.json --cool-off 7 --output reports
```

`--cool-off 日数`（1〜3650）を指定すると、公開から指定日数未満のnpm・PyPI・Packagistのリリースを`SC-PACKAGE-AGE-UNVERIFIED`として報告します。パッケージ名とバージョンを`registry.npmjs.org`、`pypi.org`、`repo.packagist.org`に送信します。公開日を取得できなかったリリースは指摘になりませんが、その場合はレポートの制約事項（Word報告書を含む）に、一部のコンポーネントでクールオフ期間を確認できなかった旨を記載します。MCPの`seculens_scan`ツールでも`lockfileDir`と`coolOffDays`として指定でき、結果にはレポートの`limitations`が含まれます。

## SBOMの生成

依存関係をインストール済みのnpmプロジェクト：

```sh
seculens sbom ./my-project --format cyclonedx --output sbom.json
seculens sbom ./my-project --format spdx --output sbom.spdx.json
```

既存の`npm sbom`を呼び出し、インストールスクリプトは実行しません。`npm sbom`に対応したnpmが必要です。Python、PHP、コンテナーなどは既存のツールでSBOMを生成して読み込んでください。

## JS／TSソース解析とサプライチェーン検査

```sh
seculens scan sbom.json --db database.json --source ./src --output reports
```

直接の`eval`、`new Function`、`innerHTML`／`outerHTML`への代入に加え、サプライチェーン攻撃で悪用されやすい**子プロセス起動（`child_process`）**、**環境変数アクセス（`process.env`）**、**機密認証パス（`~/.ssh`, `~/.aws`, `~/.npmrc`など）の参照**、循環的複雑度が10を超える関数、ネスト深度が4を超える関数を確認候補として検出します。さらにプロジェクトルートの`package.json`や`package-lock.json`から、インストール時に自動実行される**ライフサイクルスクリプト（`preinstall` / `install` / `postinstall`）**を持つコンポーネントを検出します。`&&`、`||`、`??`も複雑度に加算し、入れ子の関数は個別に測定します。構文エラーは解析範囲の不足として記録します。生成物フォルダーとシンボリックリンクはスキップします。

データフロールール（`JS-TAINT-*`）は、1つの関数内（またはファイルのトップレベル）でユーザー入力をソースの記述順に追跡します。ソースは`req`／`request`の`.query`・`.body`・`.params`・`.headers`・`.cookies`、`process.argv`、`location.search`／`.hash`／`.href`、`document.cookie`／`document.URL`です。代入、`+=`、分割代入、`for...of`／`for...in`、文字列連結、テンプレートリテラル、関数呼び出しを通じて汚染が伝わり、再代入または`parseInt`、`parseFloat`、`Number`、`Boolean`、`encodeURIComponent`、`encodeURI`、`escape`、`escapeHtml`、`sanitize`を通すと解除されます。シンクは`eval`と`new Function`（`JS-TAINT-CODE`）、ファイル内でimport／requireした`child_process`の呼び出し（`JS-TAINT-COMMAND`）、`.query`・`.execute`・`.raw`の第1引数（`JS-TAINT-SQL`）、`innerHTML`／`outerHTML`への代入・`document.write`・`insertAdjacentHTML`・`res.send`（`JS-TAINT-HTML`）、`fs`のファイル操作・`res.sendFile`・`res.download`の第1引数（`JS-TAINT-PATH`）です。根拠には`source req.query (line 3) -> sink cp.exec (line 5)`のようにソースとシンクの行を記録します。引数はソースとして扱わず、入れ子の関数は別のスコープです。分岐は条件を考慮せず記述順に読みます。

構文およびメタデータに基づく確認候補です。関数間データフロー解析、フレームワーク固有のソース対応、型に基づく呼び出し解決、悪用可能性の判定、Python／PHPのAST解析はこの実装にはありません。同名のローカル変数などによる誤検出や、未検出の危険な構文があり得ます。

## ライセンスポリシー

```json
{
  "allow": ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"],
  "deny": ["AGPL-3.0-only", "AGPL-3.0-or-later"]
}
```

SPDX式を構造的に解析します。`AND`は全分岐の許可、`OR`はいずれかの選択肢の許可が必要です。`WITH`例外は式全体を明示的に許可してください。不明・独自・未記載のライセンスは要確認です。宣言されたライセンスとソースの一致、配布義務、顧客の実際の利用方法は検証しません。ポリシー未指定の場合は全ライセンスを要確認とします。

## 優先度付け

ポリシーファイルに任意の `context` を追加すると、環境に合わせて脆弱性を順位付けできます。指定しない場合、レポートに優先度は付きません。重大度とCVSSスコアは変わりません。

```json
{
  "allow": ["MIT"],
  "context": {
    "defaults": { "exposure": "internal", "justification": "社内ネットワークでのみ稼働" },
    "components": [
      { "name": "lodash", "ecosystem": "npm", "reachability": "not-reachable", "justification": "ビルドスクリプトでのみ使用" }
    ]
  }
}
```

基準は、CriticalがP1、HighとUnratedがP2、MediumがP3、LowとNoneがP4です。指定した要素ごとにP1〜P4の範囲で1段階動きます。NoneはP4のままです。

| 要素 | 上げる | 変えない | 下げる |
|---|---|---|---|
| `exposure` | `internet` | `internal` | `isolated` |
| `reachability` | `reachable` | `unknown` | `not-reachable` |
| `criticality` | `high` | `medium` | `low` |

パッケージ名（指定があれば`ecosystem`も）が一致し、その要素を指定している最初の`components`の項目が使われ、なければ`defaults`が使われます。どの項目にも`justification`が必須です。各指摘の`priority`には、使った要素、効果、出典、根拠を記録し、Wordレポートにも表示します。SecuLensは申告内容を検証しないため、優先度は悪用可能性を確定するものではありません。

## 適用除外（waiver）

適用除外は、承認済みの判断として指摘への対応を期限まで見送ることを記録します。`--waivers`でファイルを指定します。

```json
{
  "schemaVersion": "1.0",
  "waivers": [
    {
      "ruleId": "GHSA-xxxx-xxxx-xxxx",
      "subject": "pkg:npm/example@1.2.3",
      "justification": "該当関数は本番ビルドで使用していない",
      "approvedBy": "セキュリティチーム",
      "expires": "2027-03-31"
    }
  ]
}
```

```sh
seculens scan sbom.json --db osv.json --waivers waivers.json --fail-on-findings
```

- `ruleId`は指摘のルールIDまたは関連ID（エイリアス）のいずれかに一致します。`subject`（任意）は指摘の対象と完全一致が必要で、省略するとすべての対象に適用します。
- `justification`、`approvedBy`、`expires`（`YYYY-MM-DD`、当日を含む。レポート作成日（UTC）と比較）は必須です。未知のキーや不正な日付は終了コード2で拒否します。
- 適用除外した指摘は状態と根拠をそのまま残し、`waiver`（出典、理由、承認者、期限）を記録します。除外されるのは終了コードの判定のみで、Wordレポートでは指摘の下に表示します。
- 期限切れの適用除外は適用されず、確認用の`WAIVER-EXPIRED`を追加します。どの指摘にも一致しない場合は`WAIVER-UNMATCHED`を追加します。
- `seculens validate waivers.json --kind waivers`で`schemas/waivers-1.0.schema.json`に照らして検証できます。MCPの`seculens_scan`も同じ内容を`waivers`として受け付けます。

## ベースライン差分

2つの`report.json`（例: 前月のレポートと今回のレポート）を比較します。

```sh
seculens diff baseline/report.json reports/report.json -o diff.json --fail-on-new
```

- 指摘はカテゴリ、ルールID、対象、ファイルの組で対応付けます。行番号、概要、根拠の違いは無視します。同じ組が複数ある場合はレポート内の順に対応付けます。
- 各項目は`new`（新規）、`resolved`（解消）、`changed`（変更）、`unchanged`（変更なし）のいずれかです。`changes`には`status`、`severity`（レベル）、`priority`（レベル）、`waiver`のうち異なるものが入ります。
- 今回の指摘に適用除外がなく、ベースラインの適用除外が今回のレポート日付（UTC）でまだ有効な場合は、`carriedWaiver`として引き継ぎます。期限切れの適用除外は引き継がず、項目は`changed`になります。
- `-o`を省略すると差分JSONを標準出力に出します。`--fail-on-new`は、適用除外のない新規指摘に影響のある脆弱性、拒否ライセンス、セキュリティ候補があれば終了コード`1`を返します。不正なレポートは終了コード`2`です。
- 出力は`schemas/diff-1.1.schema.json`に従います（`seculens validate diff.json --kind diff`）。MCPの`seculens_diff`は`baselinePath`と`currentPath`を受け付けます。

## 修正ガイダンス

使用したDBに修正版の記載がある場合、脆弱性の指摘に`remediation.upgradeTo`を付けます。これは、導入中のバージョンより新しい`fixed`のうち、統合したどのアドバイザリにも該当しない最小のバージョンです。推奨対応も「Upgrade to X or later, …」（Word日本語版では「X以降へ更新し…」）になります。根拠はDBスナップショットのみなので、更新後の動作を必ず検証してください。該当するバージョンがない指摘は従来の推奨対応のままです。

## レビュアーノート

`--notes`で指摘にレビュアーのコメントを付けます。

```json
{
  "schemaVersion": "1.0",
  "notes": [
    { "ruleId": "GHSA-xxxx-xxxx-xxxx", "subject": "pkg:npm/lodash@4.17.20", "author": "セキュリティチーム", "text": "3月のリリースで更新予定。" }
  ]
}
```

- `ruleId`は指摘のルールIDまたは関連IDに一致します。`subject`（任意）で対象を1つに限定できます。一致したノートはファイル順に指摘の`notes`（source、author、text）へ追加し、Word報告書では指摘の下に表示します。
- どの指摘にも一致しないノートは、確認用の`NOTE-UNMATCHED`を追加します。ノートはステータスや終了コードを変えず、SecuLensは内容を検証しません。
- `seculens validate notes.json --kind notes`で`schemas/notes-1.0.schema.json`に照らして検証できます。MCPの`seculens_scan`も同じ内容を`notes`として受け付けます。

## レポートテンプレート

テンプレートでWord報告書の文言と構成を再利用できます。

```json
{
  "schemaVersion": "1.0",
  "title": "四半期サプライヤーセキュリティ評価",
  "introduction": "本評価は12月1日に納品されたリリース候補を対象とします。",
  "closing": "ご質問は security@example.com までお寄せください。",
  "issuer": "Example Security",
  "style": "customer",
  "language": "ja",
  "includeComponents": false
}
```

```sh
seculens scan sbom.json --db osv.json --template template.json
```

- `schemaVersion`以外はすべて任意です。`title`は表題を置き換え、`introduction`は冒頭の要約の後、`closing`は報告書の末尾に入ります。`includeComponents: false`で構成部品の表を省略します。
- `style`、`language`、`issuer`は既定値です。コマンドラインの`--report-style`、`--lang`、`--issuer`が優先します。
- `seculens validate template.json --kind template`で`schemas/template-1.0.schema.json`に照らして検証できます。テンプレートはJSON報告書を変えません。

## 対応入力と照合範囲

- SPDX 2.2／2.3 JSONのパッケージ情報。
- CycloneDX 1.4〜1.7 JSONのコンポーネント・依存関係情報。
- npm：SemVer。
- PyPI：PEP 440。パッケージ名を正規化します。
- Packagist：Composerの正規化に従います。先頭の`v`、1〜4桁の数値、ビルドメタデータの無視、安定度サフィックスの順序 dev < alpha（`a`）< beta（`b`）< RC < stable < patch（`pl`、`p`）。ブランチ指定（`dev-main`、`1.x-dev`）は未評価です。
- OSVの`SEMVER`／`ECOSYSTEM`範囲、明示的な影響バージョン、修正版・最終影響版・上限の境界、撤回済み情報。同一の脆弱性を指す別名はコンポーネントごとに統合します。GIT範囲のみの情報は未評価です。

対応Package URL（`pkg:npm`、`pkg:pypi`、`pkg:composer`）とバージョンが必要です。他のエコシステムは未評価として記録します。SecuLensが使う入力項目を検証しますが、規格全体への適合検証ではありません。SPDX 3、XML、暗号学的な証明の検証、顧客固有のリスク優先順位付け、ソースからのライセンス探索、インフラ設定監査は未対応です。

「一致なし」は指定データベースに一致する情報がないという意味で、安全を保証しません。必要な情報を含むスナップショットを用意してください。データベースの完全性や、脆弱なコードへの到達可能性は証明しません。

## スキーマ検証

```sh
seculens validate sbom.json                 # SPDX 2.2/2.3 または CycloneDX 1.4〜1.7 JSON
seculens validate report.json --kind report # SecuLens レポートスキーマ 1.1〜1.4
seculens validate waivers.json --kind waivers # SecuLens 適用除外ファイル 1.0
seculens validate diff.json --kind diff       # SecuLens レポート差分 1.0〜1.1
seculens validate notes.json --kind notes   # SecuLens レビュアーノート 1.0
seculens validate template.json --kind template # SecuLens レポートテンプレート 1.0
```

同梱の公式スキーマ（`schemas/`、出典・ハッシュ・ライセンスはそのREADME参照）でオフライン検証します。出力はJSON `{valid, schema, errors[]}` です。終了コード `0` は妥当、`2` は不正・未対応バージョン・入力エラーです。構造と書式の検証のみで、SBOMの網羅性や検出結果の正しさは保証しません。

## 終了コード

- `0`：解析範囲の不足なく検査完了。確認対象が残っている場合があります。
- `1`：`--fail-on-findings`指定時に、影響する脆弱性、拒否ライセンス、セキュリティ確認候補を検出。
- `2`：入力不正、実行エラー、解析範囲の不足。`--fail-on-findings`指定時は検出による終了コード1が優先されます。
- 有効な適用除外がある指摘は、終了コード`1`・`2`の判定に含めません。

詳細はJSONレポートを確認してください。Wordは既定で英語です。`--lang ja`で主要な見出しと要約を日本語化します。脆弱性情報の本文や技術的注記には元の言語が残ります。

## ライブラリAPI

```ts
import { scanSbom, validateDatabase, writeWordReport } from "seculens";

const records = validateDatabase(databaseJson);
const report = scanSbom(sbomText, records, {
  customer: "サンプル顧客",
  policy: { allow: ["MIT", "Apache-2.0"] },
});
await writeWordReport(report, "report.docx", "ja");
```

## 顧客提出用レポート

`--report-style customer`で、表紙、要約、重大度の色分け、優先順の検出一覧、番号付き詳細、コンポーネントの評価範囲表、根拠ハッシュ、ページ番号を含むWordレポートを生成します。標準形式は`--report-style standard`で指定できます。コマンド直接実行では標準形式が既定です。

```sh
seculens scan bom.json --db database.json --policy policy.json \
  --customer "顧客企業" --target "顧客Webサービス" \
  --issuer "セキュリティ評価チーム" --lang ja \
  --report-style customer --output reports/customer
```

`--target`は対象システム名で、未指定時はSBOMのファイル名です。`--issuer`は表紙の作成者・文書の著者です。両方とも省略できます。レポートIDにはSBOMハッシュ、DBハッシュ、評価日時を使います。検出番号で一覧と詳細を対応させ、コード・ライセンスの確認状態と脆弱性の重大度を分けて表示します。

重大度の色はCritical／Highが赤、Mediumが黄、Lowが青、Noneが緑、Unratedが灰色です。色に加えてラベルも表示します。脆弱性の件数はコンポーネントごとに別名を統合し、カテゴリ別件数には確認候補も含めます。CVSSの0点／Noneは重大度の区分であり、脆弱性がないことの証明ではありません。

重大度は検証済みCVSS 3.0／3.1基本ベクトル、CVSS 4.0ベクトル、または認識可能な`database_specific.severity`に基づきます。パッケージ固有のOSV `affected.severity`は、その影響エントリーの全体ベクトルより優先します。別名統合時には根拠を保存し、対応する重大度のうち最も高いものを表示します。情報源で評価が異なる場合もラベル・ベクトル・スコアをJSONに残します。CVSS 2や不正なベクトルは計算せず、他に使える情報がなければUnratedです。本文、AST確認候補、ライセンスから重大度を推測しません。

JSONスキーマ1.1には任意の`severity`（重大度、任意の基本スコア、情報源ID・フィールドパス・元の値）とCLIの`sourceAnalysis`実行情報を追加しています。表示用の並び替えで評価JSONは変更しません。Wordには重大度の根拠を簡潔に表示し、元のメタデータと参照先はJSONに保存します。このモードは表示形式と重大度の根拠を追加するもので、脆弱性の照合条件は変えません。

参照：[CVSS 3.1仕様](https://www.first.org/cvss/v3.1/specification-document)、[OSVスキーマ](https://ossf.github.io/osv-schema/)。

```js
await writeWordReport(report, "customer.docx", "ja", {
  style: "customer",
  issuer: "評価チーム",
});
```

## Model Context Protocol (MCP) サーバー

Claude Desktop、Cursor、AntigravityなどのAIアシスタントからSecuLensの機能（SBOMスキャン、コード解析、ライセンス判定、顧客レポート生成）を直接呼び出すことができます。

```sh
seculens mcp
```

### Claude Desktop / Cursor の設定例 (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "seculens": {
      "command": "seculens",
      "args": ["mcp"]
    }
  }
}
```

提供されるMCPツール：
* `seculens_scan`: SBOMの脆弱性・ライセンス検査
* `seculens_analyze`: ソースコードのAST解析・サプライチェーン検査
* `seculens_check_license`: SPDXライセンス式のポリシー適合判定
* `seculens_generate_report`: 顧客提出用Word/JSONレポートの生成
* `seculens_diff`: 2つのレポートの指摘の差分

## 開発

```sh
npm ci
npm test
npm pack
```

[設計とロードマップ](docs/architecture.md)、[セキュリティポリシー](SECURITY.md)も参照してください。

## ライセンス

Apache-2.0です。TrivyおよびSECULENSという名称の光学レンズ企業とは独立したプロジェクトです。脆弱性情報には各情報源のライセンスが適用され、ソフトウェアのライセンスが取得したデータベースにも適用されるとは限りません。

日本語WordレポートにはNoto Sans JP（SIL OFL 1.1）を埋め込みます。表示環境による文字の違いを抑えるため、レポート容量は約4 MB増えます。
