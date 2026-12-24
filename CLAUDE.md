# CLAUDE.md

A Kotlin implementation of ICRC-167 sign-in for Android: delegation chains, certificate and
canister-signature (BLS12-381) verification, an IC agent, an Android library, and a demo app.
README.md is the design record; read the relevant section before changing behaviour.
Write code, comments and commit messages in English, matching the existing style.

## Layout

- `icrc167-core` / `icrc167-crypto` / `icrc167-certificate` / `icrc167-canister-sig` / `icrc167-agent` — plain JVM modules, unit-tested against recorded vectors in `src/test/resources/vectors/`
- `icrc167-android` — the Android library; `demo` — the demo app; `probe` — a tiny app used to check what D8 does to MIRACL
- `icrc167-canister-sig/src/miracl/` — vendored MIRACL (`scripts/vendor-miracl.sh`); do not edit by hand
- `fake-signer` — a stand-in signer for tests; `callback-origin` — the static site (Vercel) that hosts the App Link callback and `.well-known` files
- `.github/workflows/` — CI is the source of truth for what is checked

## Running checks

There is no Gradle wrapper. In a Claude Code cloud container, run once:

```bash
bash scripts/cloud-setup.sh   # JDK 17, Gradle 9.6.1, Maven Central mirror, Android SDK 36 (~30 s)
```

Then plain `gradle` works:

```bash
gradle --no-daemon :icrc167-core:test :icrc167-crypto:test :icrc167-certificate:test :icrc167-canister-sig:test :icrc167-agent:test
gradle --no-daemon :icrc167-android:assembleDebug :icrc167-android:assembleDebugAndroidTest :demo:assembleDebug :demo:assembleDebugAndroidTest
bash scripts/test-head-green-gate.sh
gradle --no-daemon :icrc167-agent:test --tests "*LiveIcTest*" -Dicrc167.live=1   # against mainnet; free, no secrets
```

Measured on 2026-11-01: 216 JVM tests pass (6 skipped = the live tests, off by default), both
Android assemblies build, the live test passes 6/6.

What the setup script works around:
- Maven Central returns 429 to the shared egress IP. A user-level init script
  (`~/.gradle/init.d/`) points it at Google's mirror; the repository's build is unchanged.
- The image has Gradle 8.14 and JDK 21 only; AGP 9.5 needs Gradle 9.6+, the toolchain is 17.

`ANDROID_HOME` stays unset in the shell; Gradle finds the SDK through `local.properties`, which the
script writes. Only the `min-sdk` job's dexdump step needs it:
`export ANDROID_HOME=/root/.local/opt/android-sdk`.

Not possible in the cloud container: the device tests (`scripts/device-tests.sh`, emulator) —
there is no `/dev/kvm`. Leave those to the CI emulator job.

## Rules

- `bcprov-jdk18on` and `bcutil-jdk18on` are on different versions on purpose. Do not align them.
- Do not deploy or release from a session: `deploy-callback-origin.yml` (Vercel) and `demo-release.yml` (keystore) use secrets and are for a person to run.
- Prefer measured claims: when a comment or README states a fact, it was checked. Keep it that way.
- Do not force-push from a cloud session; the permission check blocks it. To restart a branch whose PR was already merged, merge the old remote branch into the new one and push normally.

## 一時ファイルの置き方（2026-12-20）

- 一時ファイル（確認用スクリプト・画面写真・ログ・PR の本文の下書き）はリポジトリに置かず、セッションの一時フォルダ（クラウドは scratchpad、ローカルは決めた作業用フォルダ）に置く。
- 一時フォルダの直下にはファイルを置かない。`tasks/<作業名>/` を作り、その中だけに置く。何度も使う道具は `bin/`、終わった作業は `archive/` に移す。
- 一時フォルダの `README.md` にこの決まりを書いておき、作業の前に読む。

## 確認の量とレビュー（2026-12-23）

- このリポジトリに別の決まりがあるときは、そちらを優先する。
- 変えた所のテストを 1 回、最後に全体を 1 回。通ったテストの走らせ直しや、頼まれていない新旧の速度比較はしない。再現しにくいバグ、DB の移行、本番・認証が絡む変更、研究の測定は、必要なだけ確かめる。
- レビュー（サブエージェント・ほかのセッション・CodeRabbit）の意見は、実コード・実データで確かめてから採るか決める。反対されただけで止まらない。
- 人に見せる図・ページ・動画は、作っていないサブエージェントに厳しく見てもらって直す（最大 2 回）。渡すときに、弱い所と確かめられなかった所を書く。

## 頼み方と確かめ方（2026-12-24）

- このリポジトリに別の決まりがあるときは、そちらを優先する。凍結した研究のコードや事前登録の手順は変えない。
- サブエージェントや定期実行に頼むときは、結果・範囲・根拠にするデータ・終わりの条件を書く。細かい手順は、外すと壊れるものだけ書く。
- 画面やアプリを変えたら、テストだけで済ませず、実際に動かして結果を見る。起動や確認に手間がかかるなら、動かして確かめた手順・操作の流れ・合格の条件・証拠の出し方を `.claude/skills/verify/SKILL.md` に残す（鍵や個人情報は書かない）。
- 速さや大きさを直すときは、先に数値の目標を決め、測って直すのを繰り返す。
- 判断を誤ったら、何を知っていれば正しくできたかを考え、このリポジトリの文書に足す。
