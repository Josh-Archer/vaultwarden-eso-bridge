# Changelog

## [0.10.1](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.10.0...v0.10.1) (2027-01-01)


### Bug Fixes

* **bw-cli:** add background session-recovery loop for unready backends ([#105](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/105)) ([0a1856a](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/0a1856a8301af801319d35dbb7cd140ba3c8bad7))
* **bw-cli:** override node-forge and ws to patched versions ([#107](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/107)) ([d4ab251](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/d4ab251a9383fdda3e8c7aff5f4944431b65fd8c))
* **compat:** clear bw CLI advisories and add ESO 3.0.0 ([#109](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/109)) ([dfa56c8](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/dfa56c8ba88102fd5ac09348ee7c7bb9295cb5c1)), closes [#108](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/108)

## [0.10.0](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.9.8...v0.10.0) (2026-12-13)


### Features

* **compat:** monthly recheck of compat matrix drift and bw CLI CVEs ([#97](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/97)) ([fd0c590](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/fd0c59089fbbde7c4b8bd223782947f5a0711d29))


### Bug Fixes

* **bw-cli:** bump Bitwarden CLI to 2026.11.2 and refresh the compat matrix ([#103](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/103)) ([b22bc41](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/b22bc4162a2980ea75e3f4c65815cf55b1f825b6)), closes [#98](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/98)
* **image:** run apk upgrade so Alpine security fixes published after the pinned base image land (Trivy HIGH) ([fd0c590](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/fd0c59089fbbde7c4b8bd223782947f5a0711d29))


### Continuous Integration

* **compat:** upload the recheck report from the hidden .artifacts directory ([#102](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/102)) ([129f713](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/129f7138852372cf3479c705d90e997a5e819e57))

## [0.9.8](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.9.7...v0.9.8) (2026-11-24)


### Bug Fixes

* **bw-cli:** error on duplicate exact-name items instead of reading the first match ([#94](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/94)) ([6b00644](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/6b00644ea424d2b515024b5f500df3dc58518302))

## [0.9.7](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.9.6...v0.9.7) (2026-11-22)


### Bug Fixes

* patch Bitwarden CLI dependencies and gate vulnerabilities ([#92](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/92)) ([2928ec5](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/2928ec5f3358af5af8eb9fa22a9b64c621104f87))

## [0.9.6](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.9.5...v0.9.6) (2026-11-21)


### Continuous Integration

* open release-please PRs with a repo-scoped GitHub App ([#88](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/88)) ([b91c735](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/b91c735778dbe72565bd924ff9f2b1c74a23b575))

## [0.9.5](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.9.4...v0.9.5) (2026-11-19)


### Bug Fixes

* **bridge:** constant-time token compare, bw session off argv, bounded request body ([#83](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/83)) ([4345c8a](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/4345c8a82e91150b22a3121708259a8ff0d8f971))
* **ci:** call publish-chart from release-please via workflow_call ([#87](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/87)) ([8d7115e](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/8d7115e074e5f31e3fc89b98f24316995c6798a6)), closes [#75](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/75)


### Build System

* pin base image by digest, lock bw CLI install, enable provenance and SBOM ([#85](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/85)) ([221a760](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/221a760dee8caa5398f3d83dd894568153bb4a5d))


### Continuous Integration

* **tests:** lint and render the Helm chart on pull requests ([#89](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/89)) ([eab3b9c](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/eab3b9c2269a8edc02350e0315427115e14c58a2))

## [0.9.4](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.9.3...v0.9.4) (2026-11-14)


### Bug Fixes

* **ci:** use dedicated release automation token ([#81](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/81)) ([42a2639](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/42a2639cd1a63bf8800f87a1b9da23a590cbc00f))

## [0.9.3](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.9.2...v0.9.3) (2026-11-09)


### Documentation

* add ESO and bw CLI compatibility matrix and 1.0 criteria ([#73](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/73)) ([a668a38](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/a668a38bbe6c336ea3f3f379ddb12b8581529d48)), closes [#70](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/70)

## [0.9.2](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.9.1...v0.9.2) (2026-11-01)


### Continuous Integration

* run every job on the shared UECB runner pool ([#71](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/71)) ([7e7461e](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/7e7461ec5c8557eed02d4ec253c44c728c6e227a))

## [0.9.1](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.9.0...v0.9.1) (2026-10-25)


### Continuous Integration

* pin GitHub Actions to commit SHAs and add least-privilege permissions ([#68](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/68)) ([3024b06](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/3024b0666f3faad887c0473797d442e969833183))

## [0.9.0](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.8.0...v0.9.0) (2026-10-18)


### Features

* log successful secret reads with the caller ([#63](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/63)) ([15f683a](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/15f683a0efa526b5577ce21d651d74cdec64fc40)), closes [#52](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/52)
* **security:** limit which secrets each service account can read ([#61](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/61)) ([eeccdb7](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/eeccdb78e48b1748927579571b4815849ed96cb1))

## [0.8.0](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.7.1...v0.8.0) (2026-10-17)


### Features

* **sync:** join the Vaultwarden notifications hub ([#53](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/53)) ([#64](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/64)) ([f3fa3cb](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/f3fa3cb94aa54526f3df2e29dcea33e3cae9b828))

## [0.7.1](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.7.0...v0.7.1) (2026-09-23)


### Bug Fixes

* **backend:** clear login username and password on secret delete ([#55](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/55)) ([#58](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/58)) ([363e7b0](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/363e7b0a43f59cf2e699fd36679e9967c56b6085))
* **backend:** do not decode plaintext BWS attachments as base64 ([#56](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/56)) ([#59](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/59)) ([b8066b8](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/b8066b8497deb48a921f8ac950bcc0cde60f3d5e))
* **backend:** raise on secret lookup miss instead of first search hit ([#54](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/54)) ([#57](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/57)) ([7e8bbe3](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/7e8bbe3c8ee86949505b995508fb959a31d19975))

## [0.7.0](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.6.2...v0.7.0) (2026-09-04)


### Features

* **provisioning:** auto-generate missing secrets from ExternalSecret annotations ([#49](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/49)) ([0e5b649](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/0e5b649a87b3da1434cbf6ff8a05801ea4d7da28)), closes [#22](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/22)

## [0.6.2](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.6.1...v0.6.2) (2026-09-04)


### Bug Fixes

* **backend:** ignore logout required during server config and guard websocket startup ([#47](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/47)) ([13495a2](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/13495a21488a8bca208631563ff3409f2bffd374))

## [0.6.1](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.6.0...v0.6.1) (2026-09-01)


### Bug Fixes

* **backend:** define render_item_name on BwCliBackend, MockBackend, and SecretBackend ([#44](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/44)) ([#45](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/45)) ([09c8943](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/09c8943850972017fb297f889d25d933c3278b5c))

## [0.6.0](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.5.0...v0.6.0) (2026-08-30)


### Features

* **push:** support ESO PushSecret controller for bidirectional secret write-back ([#25](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/25)) ([#40](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/40)) ([46efaf1](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/46efaf179e941e192dc69edea3c79ed7ee2020d6))
* **sync:** Vaultwarden WebSocket listener for real-time secret updates ([#24](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/24)) ([#42](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/42)) ([da6a919](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/da6a9190ff97dcf164fae7c2e21c3409c0261707))


### Bug Fixes

* **docs:** sanitize BWS token examples and test fixtures ([#43](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/43)) ([9164d37](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/9164d379ca404c8bc5f13d9c87fbf1774070797e))

## [0.5.0](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.4.0...v0.5.0) (2026-08-30)


### Features

* **backend:** native Bitwarden Secrets Manager (BWS) machine account provider ([#28](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/28)) ([#38](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/38)) ([b1e03ad](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/b1e03adb83c27e96e2594bbacd9d99f6b85d718c))

## [0.4.0](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.3.0...v0.4.0) (2026-08-30)


### Features

* **security:** Kubernetes ServiceAccount TokenReview authentication and TLS ([#27](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/27)) ([#36](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/36)) ([a59e784](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/a59e7848ca1399e2c71ef03432ae1a5cd9acda28))

## [0.3.0](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.2.0...v0.3.0) (2026-08-30)


### Features

* **api:** add multi-key bulk JSON, negative caching, and file attachments ([#19](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/19), [#20](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/20), [#23](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/23)) ([#32](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/32)) ([43f19ea](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/43f19eac0d2e74a705ba5894b3f2ee61393051d8))
* **api:** add POST /v1/admin/ensure and /v1/admin/rotate endpoints ([#21](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/21)) ([#35](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/35)) ([03b1021](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/03b10211688ee2cd8350ae91b7f49ab5c65b76f2))
* **helm:** add ServiceMonitor, PrometheusRule, and PodDisruptionBudget templates ([#26](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/26)) ([#34](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/34)) ([0b0b857](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/0b0b857925a2e84a25cc187bca356a3d4932d1ac))

## [0.2.0](https://github.com/Josh-Archer/vaultwarden-eso-bridge/compare/v0.1.8...v0.2.0) (2026-08-23)


### Features

* add end-to-end ESO webhook examples and ExternalSecret samples ([#2](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/2)) ([#8](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/8)) ([4028ab4](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/4028ab433d7068bbdbf354df864c3890735157c8))
* **bridge:** harden public chart defaults and docs ([d71f08d](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/d71f08dff9ec648adafd8af50d094af0c190ad4f))
* multi-arch (amd64+arm64) bridge image publish (0.1.8) ([#17](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/17)) ([4a7c03e](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/4a7c03e8dede7682a24007e7f9ea13e53cd3c64b))
* optional HTTP cache TTL for hot secret keys ([#4](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/4)) ([#11](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/11)) ([40ca732](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/40ca732b468c74f31d9f1dd258e792bd29967dca))
* session readiness and auth refresh metrics ([#3](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/3)) ([#12](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/12)) ([d1f14ed](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/d1f14ed595861adcf8e91e4878fd87de37c9906c))


### Bug Fixes

* complete 0.1.6 session ready lock and auth bootstrap (release as 0.1.7) ([#15](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/15)) ([76becc6](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/76becc6c40511b2df408389734a9fac1294adc81))
* prefer strict token matching over silent variant expand ([#6](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/6)) ([#9](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/9)) ([65c62cf](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/65c62cfbf1eecd873c1bc3659b1a2e541eaedcf1))
* restore clean bridge 0.1.7 (session lock + parse_bool_env) ([#16](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/16)) ([e576550](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/e576550afcde0fe5d583e3d7f01b6cdb4c22dff8))
* restore parse_bool_env for BRIDGE_TOKEN_LEGACY_VARIANTS ([#14](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/14)) ([7e646c0](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/7e646c0ff33b503212a454c706f7395fd0e4737a))
* use external repo chart path in publish script ([eb1fb8f](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/eb1fb8ffd36529d73b2c245aa9282cb8bb08fefc))


### Miscellaneous Chores

* **chart:** bump vaultwarden-eso-bridge to 0.1.1 ([361436c](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/361436ce57230e8edbabf58bfc5477608049039e))
* remove pycache artifacts and add gitignore ([94eb343](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/94eb34329e8c0321219e428a0f45f2d1783f6746))


### Continuous Integration

* add Release-Please automated release pipeline ([#18](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/18)) ([#30](https://github.com/Josh-Archer/vaultwarden-eso-bridge/issues/30)) ([9c25073](https://github.com/Josh-Archer/vaultwarden-eso-bridge/commit/9c25073c65a683218b482cd8db7d216e3688a8aa))
