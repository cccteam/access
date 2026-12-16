# Changelog

## [0.12.3](https://github.com/cccteam/access/compare/v0.12.2...v0.12.3) (2026-12-16)


### Features

* Remediate Go stdlib, x/net and klauspost/compress vulnerabilities ([#256](https://github.com/cccteam/access/issues/256)) ([23315dd](https://github.com/cccteam/access/commit/23315dd1ce24c2db49e18fdec6b9f46189e28ccb))


### Code Upgrade

* **deps:** bump the github-actions group across 1 directory with 4 updates ([#252](https://github.com/cccteam/access/issues/252)) ([ec62f4f](https://github.com/cccteam/access/commit/ec62f4f0da3fb0c1309e1c86d3859f939dd01080))
* **deps:** bump the go-dependencies group across 1 directory with 7 updates ([#260](https://github.com/cccteam/access/issues/260)) ([1378767](https://github.com/cccteam/access/commit/13787672580e20097ae21b7c75c2380682f4d5f4))

## [0.12.2](https://github.com/cccteam/access/compare/v0.12.1...v0.12.2) (2026-11-18)


### Features

* bump Go to 1.27.4 to fix GO-2026-6859 ([#247](https://github.com/cccteam/access/issues/247)) ([8c79dcd](https://github.com/cccteam/access/commit/8c79dcde97a5d0f5be500c448f8acb1432b1222a))


### Code Upgrade

* **deps:** bump the github-actions group across 1 directory with 4 updates ([#248](https://github.com/cccteam/access/issues/248)) ([43f8f2c](https://github.com/cccteam/access/commit/43f8f2cc589521b75de758bf921cf83efdc56259))
* **deps:** bump the go-dependencies group across 1 directory with 2 updates ([#249](https://github.com/cccteam/access/issues/249)) ([c63b252](https://github.com/cccteam/access/commit/c63b25249f2e1e6a71e3e7b2f63d8c37eb0aa6ed))

## [0.12.1](https://github.com/cccteam/access/compare/v0.12.0...v0.12.1) (2026-11-06)


### Features

* **deps:** bump go-jose/v4 to v4.1.7 ([#241](https://github.com/cccteam/access/issues/241)) ([f42937b](https://github.com/cccteam/access/commit/f42937b7b6c5d6ff99bcd9eb432402d56db1d24b))


### Code Upgrade

* **deps:** bump the go-dependencies group across 1 directory with 6 updates ([#242](https://github.com/cccteam/access/issues/242)) ([725806e](https://github.com/cccteam/access/commit/725806e0a0b583e88d5183de7556e743b395ae8b))

## [0.12.0](https://github.com/cccteam/access/compare/v0.11.2...v0.12.0) (2026-10-28)


### ⚠ BREAKING CHANGES

* every role carries a description, a role name follows one grammar, and Roles lists each role's name and description ([#239](https://github.com/cccteam/access/issues/239))

### Features

* every role carries a description, a role name follows one grammar, and Roles lists each role's name and description ([#239](https://github.com/cccteam/access/issues/239)) ([3c91679](https://github.com/cccteam/access/commit/3c916793c6c54a8b82effd1565cdeee73603c0c4))


### Code Upgrade

* **deps:** bump cccteam/github-workflows/.github/workflows/release-please.yml from 7.0.0 to 8.2.3 in the github-actions group across 1 directory ([#227](https://github.com/cccteam/access/issues/227)) ([881edb4](https://github.com/cccteam/access/commit/881edb483c950f8fc58e0bfe832949331f76bc3a))
* **deps:** bump google.golang.org/api from 0.304.0 to 0.306.0 in the go-dependencies group ([#238](https://github.com/cccteam/access/issues/238)) ([a522aa5](https://github.com/cccteam/access/commit/a522aa50d492bed8a455b69870beb48fe4612e3b))

## [0.11.2](https://github.com/cccteam/access/compare/v0.11.1...v0.11.2) (2026-10-22)


### Code Upgrade

* **deps:** bump the go-dependencies group across 1 directory with 2 updates ([#236](https://github.com/cccteam/access/issues/236)) ([bb21dd7](https://github.com/cccteam/access/commit/bb21dd7233791fd3825d309f8f08419e8ca337e7))
* **deps:** Go 1.27.3; crypto/x509 GO-2026-6809 fixed ([#234](https://github.com/cccteam/access/issues/234)) ([310db7a](https://github.com/cccteam/access/commit/310db7a09ffbe94736d2cd12293c84624d90d8b7))

## [0.11.1](https://github.com/cccteam/access/compare/v0.11.0...v0.11.1) (2026-10-19)


### Code Upgrade

* **deps:** bump the go-dependencies group across 1 directory with 7 updates ([#231](https://github.com/cccteam/access/issues/231)) ([e905442](https://github.com/cccteam/access/commit/e9054422be716e22a7838887f960937bd4c3e7c2))

## [0.11.0](https://github.com/cccteam/access/compare/v0.10.3...v0.11.0) (2026-10-19)


### ⚠ BREAKING CHANGES

* ResolveRole replaces RoleExists on UserManager: a role name is matched without regard to case and answered in the store's spelling ([#228](https://github.com/cccteam/access/issues/228))

### Features

* ResolveRole replaces RoleExists on UserManager: a role name is matched without regard to case and answered in the store's spelling ([#228](https://github.com/cccteam/access/issues/228)) ([1a09d4b](https://github.com/cccteam/access/commit/1a09d4b7f871ce66a1ee677f1b393b8bc7bf2726))


### Bug Fixes

* Close waits for the change announcement a write started, so a seed right before exit reaches the other instances ([#229](https://github.com/cccteam/access/issues/229)) ([6ef3e61](https://github.com/cccteam/access/commit/6ef3e6171d167808663e68bb49f21090d397f02a))

## [0.10.3](https://github.com/cccteam/access/compare/v0.10.2...v0.10.3) (2026-10-09)


### Bug Fixes

* request bodies decode with httpio's StructDecoder; the module no longer requires resource ([#224](https://github.com/cccteam/access/issues/224)) ([3b7863c](https://github.com/cccteam/access/commit/3b7863c3cc16e7d355e858b72ea90c00815c9651))

## [0.10.2](https://github.com/cccteam/access/compare/v0.10.1...v0.10.2) (2026-10-09)


### Code Upgrade

* **deps:** Go 1.26.9 and golang.org/x/net v0.60.0; net/http GO-2026-6612, GO-2026-6613 and GO-2026-6617 fixed ([#221](https://github.com/cccteam/access/issues/221)) ([6f6d1cb](https://github.com/cccteam/access/commit/6f6d1cbad80a329a7ee3905aedb33369306909d9))

## [0.10.1](https://github.com/cccteam/access/compare/v0.10.0...v0.10.1) (2026-10-06)


### Bug Fixes

* accesstypes is pinned at its release v0.6.0 in place of the pseudo-version of the same commit, so the next access release depends on released code alone ([#218](https://github.com/cccteam/access/issues/218)) ([35fefa8](https://github.com/cccteam/access/commit/35fefa8683485a572ad42e933f58862211cf7df4))

## [0.10.0](https://github.com/cccteam/access/compare/v0.9.11...v0.10.0) (2026-10-06)


### ⚠ BREAKING CHANGES

* ABAC implementation ([#205](https://github.com/cccteam/access/issues/205))
* replace casbin with typed policy stores and a compiled snapshot engine ([#201](https://github.com/cccteam/access/issues/201))

### Features

* ABAC implementation ([#205](https://github.com/cccteam/access/issues/205)) ([1980d60](https://github.com/cccteam/access/commit/1980d60b31e722535ff0c7d652defd29a6acd287))
* add policy change signaling, heartbeat reload, and engine-equivalence deploy gate ([#200](https://github.com/cccteam/access/issues/200)) ([1ec7b09](https://github.com/cccteam/access/commit/1ec7b092204148d3db3f5ead0ec358ea5e3d3d0d))
* bump grpc dep to v1.83.2 to fix vuln ([#209](https://github.com/cccteam/access/issues/209)) ([5d3e8a7](https://github.com/cccteam/access/commit/5d3e8a7c90d3bef7fe510f5d1616fe47dd1b01a5))
* bump OpenTelemetry-Go deps to fix vuln ([#213](https://github.com/cccteam/access/issues/213)) ([30a38dd](https://github.com/cccteam/access/commit/30a38dd8a9e4b7763b0da6e3485aa4fc108d909f))
* replace casbin with typed policy stores and a compiled snapshot engine ([#201](https://github.com/cccteam/access/issues/201)) ([f296fe6](https://github.com/cccteam/access/commit/f296fe6858a4d7f416276956d180639c761192f9))
* swap permission checks to compiled snapshot evaluator over casbin_rule ([#199](https://github.com/cccteam/access/issues/199)) ([17e9e80](https://github.com/cccteam/access/commit/17e9e80a92fe7c547054abe890855c4a0ab0f408))
* upgrade `moby/go-archive` dep to fix vuln ([#204](https://github.com/cccteam/access/issues/204)) ([e2bcf2f](https://github.com/cccteam/access/commit/e2bcf2f13ac2c4ccc1aa003436e598642031ca20))


### Code Refactoring

* introduce engine seam behind access checks and user management ([#192](https://github.com/cccteam/access/issues/192)) ([0e19eec](https://github.com/cccteam/access/commit/0e19eec887b47c297beb0fdcc0c3316002eb8c32))

## [0.9.11](https://github.com/cccteam/access/compare/v0.9.10...v0.9.11) (2026-08-18)


### Features

* bump Go version to 1.26.6 ([#195](https://github.com/cccteam/access/issues/195)) ([55fd13e](https://github.com/cccteam/access/commit/55fd13e6ec453b19fe8dceafc3a452f944078972))

## [0.9.10](https://github.com/cccteam/access/compare/v0.9.9...v0.9.10) (2026-07-20)


### Features

* decouple MigrateRoles from resource.Collection ([#188](https://github.com/cccteam/access/issues/188)) ([44d4365](https://github.com/cccteam/access/commit/44d43652e00a6795c7c31daf60f1d62089a020d4))

## [0.9.9](https://github.com/cccteam/access/compare/v0.9.8...v0.9.9) (2026-07-14)


### Features

* bump Go version to 1.26.5 to fix vuln ([#183](https://github.com/cccteam/access/issues/183)) ([df6a206](https://github.com/cccteam/access/commit/df6a206694ee9dcbd4829ef4751b9e1556869a82))

## [0.9.8](https://github.com/cccteam/access/compare/v0.9.7...v0.9.8) (2026-06-16)


### Features

* bump Go to 1.26.4 to resolve vulns ([#176](https://github.com/cccteam/access/issues/176)) ([3154d21](https://github.com/cccteam/access/commit/3154d21977178575851d9c7a40a03ddf0887137b))

## [0.9.7](https://github.com/cccteam/access/compare/v0.9.6...v0.9.7) (2026-05-13)


### Features

* Add RoleRequireResources method to check role permissions for resources ([#162](https://github.com/cccteam/access/issues/162)) ([9301462](https://github.com/cccteam/access/commit/930146250b3882541225727f73f1a5b47ed9a213))
* fix vulns GO-2026-4971 and GO-2026-4918 ([#169](https://github.com/cccteam/access/issues/169)) ([55e1ec6](https://github.com/cccteam/access/commit/55e1ec6d355fcd72cf0be99e241ef1f38455dc88))

## [0.9.6](https://github.com/cccteam/access/compare/v0.9.5...v0.9.6) (2026-04-15)


### Features

* upgrade Go patch version to address vulns ([#159](https://github.com/cccteam/access/issues/159)) ([ffd8a03](https://github.com/cccteam/access/commit/ffd8a03522fa911f0fed096e1182039bb42b7c78))

## [0.9.5](https://github.com/cccteam/access/compare/v0.9.4...v0.9.5) (2026-03-20)


### Bug Fixes

* address active Trivy security incident ([#153](https://github.com/cccteam/access/issues/153)) ([715e009](https://github.com/cccteam/access/commit/715e0093771dfada3ef3b85933b3fe6f72993777))

## [0.9.4](https://github.com/cccteam/access/compare/v0.9.3...v0.9.4) (2026-03-10)


### Features

* upgrade to Go 1.26 ([#149](https://github.com/cccteam/access/issues/149)) ([9d966d3](https://github.com/cccteam/access/commit/9d966d3dd38c8107b3e7359a41a3d6c6157d03c0))

## [0.9.3](https://github.com/cccteam/access/compare/v0.9.2...v0.9.3) (2026-02-24)


### Features

* upgrade otel sdk to address CVE-2026-24051 ([#142](https://github.com/cccteam/access/issues/142)) ([f34c443](https://github.com/cccteam/access/commit/f34c443e37f0f34f33039df4ee2ea2290ec86e82))

## [0.9.2](https://github.com/cccteam/access/compare/v0.9.1...v0.9.2) (2026-02-10)


### Code Refactoring

* Migrate to using our tracer.Start() ([#137](https://github.com/cccteam/access/issues/137)) ([e589979](https://github.com/cccteam/access/commit/e589979cd801d7f75f366d2eb0a4d22ce432f8b4))


### Code Upgrade

* Update Go dependencies ([#137](https://github.com/cccteam/access/issues/137)) ([e589979](https://github.com/cccteam/access/commit/e589979cd801d7f75f366d2eb0a4d22ce432f8b4))
* Upgrade Go to address GO-2026-4337 ([#137](https://github.com/cccteam/access/issues/137)) ([e589979](https://github.com/cccteam/access/commit/e589979cd801d7f75f366d2eb0a4d22ce432f8b4))

## [0.9.1](https://github.com/cccteam/access/compare/v0.9.0...v0.9.1) (2026-02-02)


### Features

* update Go to v1.25.6 ([#133](https://github.com/cccteam/access/issues/133)) ([8fea875](https://github.com/cccteam/access/commit/8fea875c6b87349f56350142edf91d803ffb82ce))

## [0.9.0](https://github.com/cccteam/access/compare/v0.8.10...v0.9.0) (2025-12-08)


### ⚠ BREAKING CHANGES

* Removed `validate` parameter from `Controller.Handlers()` method ([#117](https://github.com/cccteam/access/issues/117))

### Features

* bump Go version to 1.25.5 due to vuln ([#125](https://github.com/cccteam/access/issues/125)) ([17aedba](https://github.com/cccteam/access/commit/17aedba625dbdd68f388dc132338865ccce59244))


### Code Cleanup

* Remove unneeded validator from package to simplify usage ([#117](https://github.com/cccteam/access/issues/117)) ([fe992f7](https://github.com/cccteam/access/commit/fe992f761622ba90515d4b6835ab5a0fde8c3308))
* Removed `validate` parameter from `Controller.Handlers()` method ([#117](https://github.com/cccteam/access/issues/117)) ([fe992f7](https://github.com/cccteam/access/commit/fe992f761622ba90515d4b6835ab5a0fde8c3308))

## [0.8.10](https://github.com/cccteam/access/compare/v0.8.9...v0.8.10) (2025-11-24)


### Features

* upgrade x/crypto pkg to address vulns ([#115](https://github.com/cccteam/access/issues/115)) ([8c5905b](https://github.com/cccteam/access/commit/8c5905b6b34675b2c8fc2354fb3d324ee2d2fe7c))


### Documentation

* Add documentation ([#116](https://github.com/cccteam/access/issues/116)) ([a47e1a7](https://github.com/cccteam/access/commit/a47e1a712e94d96f212240f64ca2720d58083e18))

## [0.8.9](https://github.com/cccteam/access/compare/v0.8.8...v0.8.9) (2025-11-14)


### Features

* upgrade to Go v1.25 ([#110](https://github.com/cccteam/access/issues/110)) ([db98280](https://github.com/cccteam/access/commit/db9828002ad0bb5e0a95c4327440ade946e13d03))

## [0.8.8](https://github.com/cccteam/access/compare/v0.8.7...v0.8.8) (2025-11-03)


### Features

* bump Go version to 1.24.9 due to vuln ([#104](https://github.com/cccteam/access/issues/104)) ([92134cb](https://github.com/cccteam/access/commit/92134cb77e230558a89537a00446f889fa355afe))

## [0.8.7](https://github.com/cccteam/access/compare/v0.8.6...v0.8.7) (2025-09-22)


### Features

* bump Go version to 1.24.6 due to vuln ([#98](https://github.com/cccteam/access/issues/98)) ([3c8a62c](https://github.com/cccteam/access/commit/3c8a62c6cff8dbd8a36b775738cb7ac3ff152933))

## [0.8.6](https://github.com/cccteam/access/compare/v0.8.5...v0.8.6) (2025-06-24)


### Code Upgrade

* bump Go dependencies version to address vuln (https://github.com/cccteam/access/pull/88) ([b9e2393](https://github.com/cccteam/access/commit/b9e2393efe3093ca71f498ba7428e98ab64f9a59))

## [0.8.5](https://github.com/cccteam/access/compare/v0.8.4...v0.8.5) (2025-06-13)


### Code Upgrade

* bump Go minor version ([#82](https://github.com/cccteam/access/issues/82)) ([2277a58](https://github.com/cccteam/access/commit/2277a587afd1523ef4274ea9d1f9c2beee1a3807))

## [0.8.4](https://github.com/cccteam/access/compare/v0.8.3...v0.8.4) (2025-05-22)


### Code Upgrade

* bump Go minor version ([#73](https://github.com/cccteam/access/issues/73)) ([f4dd5ff](https://github.com/cccteam/access/commit/f4dd5ff377042271ad581aff7227e02639ee2a69))

## [0.8.3](https://github.com/cccteam/access/compare/v0.8.2...v0.8.3) (2025-04-30)


### Bug Fixes

* Update for breaking changes to upstream resource package ([#68](https://github.com/cccteam/access/issues/68)) ([b467dc8](https://github.com/cccteam/access/commit/b467dc82c0ab2c720b61b2c882585be6aa5dd15f))

## [0.8.2](https://github.com/cccteam/access/compare/v0.8.1...v0.8.2) (2025-03-20)


### Bug Fixes

* Upstream breaking change fix ([#63](https://github.com/cccteam/access/issues/63)) ([51c0bb2](https://github.com/cccteam/access/commit/51c0bb2be2155229b21cb24843f46fe04f71c4eb))

## [0.8.1](https://github.com/cccteam/access/compare/v0.8.0...v0.8.1) (2025-02-12)


### Bug Fixes

* upgrade go version ([#60](https://github.com/cccteam/access/issues/60)) ([8e4ab49](https://github.com/cccteam/access/commit/8e4ab4923c2840818a35cede95afc58de5e1597c))


### Code Upgrade

* go dependencies ([#62](https://github.com/cccteam/access/issues/62)) ([970b710](https://github.com/cccteam/access/commit/970b710d22989efe6e6b41cbb274d9a672f6724b))

## [0.8.0](https://github.com/cccteam/access/compare/v0.7.2...v0.8.0) (2024-12-18)


### ⚠ BREAKING CHANGES

* Update for dependency changes ([#55](https://github.com/cccteam/access/issues/55))

### Features

* validate update permission against immutable fields ([#51](https://github.com/cccteam/access/issues/51)) ([4c79fd9](https://github.com/cccteam/access/commit/4c79fd97c616c60ce9e2be24fff7af24e4d7a707))


### Bug Fixes

* Update for dependency changes ([#55](https://github.com/cccteam/access/issues/55)) ([0c6e23e](https://github.com/cccteam/access/commit/0c6e23efbbc05bb8eb3a00109b5e2a0208a9dbc0))

## [0.7.2](https://github.com/cccteam/access/compare/v0.7.1...v0.7.2) (2024-12-05)


### Features

* Add strict Role permission checking ([#50](https://github.com/cccteam/access/issues/50)) ([c59159b](https://github.com/cccteam/access/commit/c59159bbcf30f0498aad07107722cc58d617cb98))

## [0.7.1](https://github.com/cccteam/access/compare/v0.7.0...v0.7.1) (2024-10-28)


### Bug Fixes

* Remove duplicate logging of permissions being removed ([#44](https://github.com/cccteam/access/issues/44)) ([a65a8f7](https://github.com/cccteam/access/commit/a65a8f7d7fa1a5e24006716dfc0f74056dd6e91c))

## [0.7.0](https://github.com/cccteam/access/compare/v0.6.0...v0.7.0) (2024-10-26)


### ⚠ BREAKING CHANGES

* Fix for breaking change from httpio ([#42](https://github.com/cccteam/access/issues/42))

### Bug Fixes

* Fix for breaking change from httpio ([#42](https://github.com/cccteam/access/issues/42)) ([e4ce5eb](https://github.com/cccteam/access/commit/e4ce5eb58ba3ccb8f8dcdee1894c33925d0fa86d))

## [0.6.0](https://github.com/cccteam/access/compare/v0.5.0...v0.6.0) (2024-10-23)


### ⚠ BREAKING CHANGES

* Fix for breaking change from httpio ([#40](https://github.com/cccteam/access/issues/40))

### Bug Fixes

* Fix for breaking change from httpio ([#40](https://github.com/cccteam/access/issues/40)) ([bc3a94d](https://github.com/cccteam/access/commit/bc3a94dc0b7a6b343b620379ddb334a43ff0d3f2))

## [0.5.0](https://github.com/cccteam/access/compare/v0.4.1...v0.5.0) (2024-10-11)


### ⚠ BREAKING CHANGES

* Update for changes in the UserPermissionCollection type from accesstypes ([#35](https://github.com/cccteam/access/issues/35))

### Features

* Implement support for loading role configuration ([#36](https://github.com/cccteam/access/issues/36)) ([0317a69](https://github.com/cccteam/access/commit/0317a693726e35f8bc77b178d7c68c1803c0226d))


### Bug Fixes

* Disable database creation for Spanner adapter ([#34](https://github.com/cccteam/access/issues/34)) ([1957664](https://github.com/cccteam/access/commit/195766485bb39d2db8e547df39d3b9791b3e46af))
* Reword error message in NewAdapter function on SpannerAdapter to return the correct package ([#32](https://github.com/cccteam/access/issues/32)) ([743a989](https://github.com/cccteam/access/commit/743a9894775338672340881d51216b44127d8c15))


### Code Refactoring

* Update for changes in the UserPermissionCollection type from accesstypes ([#35](https://github.com/cccteam/access/issues/35)) ([3f05aca](https://github.com/cccteam/access/commit/3f05acadacce283279eccad88c1fddca68a56e9a))


### Code Upgrade

* Update go dependencies ([#37](https://github.com/cccteam/access/issues/37)) ([8dd9c59](https://github.com/cccteam/access/commit/8dd9c598272099ee1e7343bfd3fdb992529e7346))

## [0.4.1](https://github.com/cccteam/access/compare/v0.4.0...v0.4.1) (2024-10-08)


### Code Upgrade

* Go dependency updates ([#29](https://github.com/cccteam/access/issues/29)) ([3bc8181](https://github.com/cccteam/access/commit/3bc81819b4d980f5b0d058086d07269809f98487))

## [0.4.0](https://github.com/cccteam/access/compare/v0.3.0...v0.4.0) (2024-10-02)


### ⚠ BREAKING CHANGES

* Changed the signature of RequireResources() method. We now return a slice of missing resources ([#24](https://github.com/cccteam/access/issues/24))

### Code Refactoring

* Changed the signature of RequireResources() method. We now return a slice of missing resources ([#24](https://github.com/cccteam/access/issues/24)) ([3bf3e6b](https://github.com/cccteam/access/commit/3bf3e6b20e7e24f9f0c56eac88913867761c20ec))
* Move resourcestore package to a new location ([#24](https://github.com/cccteam/access/issues/24)) ([3bf3e6b](https://github.com/cccteam/access/commit/3bf3e6b20e7e24f9f0c56eac88913867761c20ec))

## [0.3.0](https://github.com/cccteam/access/compare/v0.2.0...v0.3.0) (2024-09-17)


### ⚠ BREAKING CHANGES

* Package resourceset was moved to httpio repository ([#22](https://github.com/cccteam/access/issues/22))
* Package accesstypes was moved to ccc repository ([#22](https://github.com/cccteam/access/issues/22))

### Features

* Implemented resource permission checking ([#22](https://github.com/cccteam/access/issues/22)) ([0a81179](https://github.com/cccteam/access/commit/0a811797d2f2a22b92d73d2f37baeacdb8db5bf7))


### Code Refactoring

* Package accesstypes was moved to ccc repository ([#22](https://github.com/cccteam/access/issues/22)) ([0a81179](https://github.com/cccteam/access/commit/0a811797d2f2a22b92d73d2f37baeacdb8db5bf7))
* Package resourceset was moved to httpio repository ([#22](https://github.com/cccteam/access/issues/22)) ([0a81179](https://github.com/cccteam/access/commit/0a811797d2f2a22b92d73d2f37baeacdb8db5bf7))

## [0.2.0](https://github.com/cccteam/access/compare/v0.1.4...v0.2.0) (2024-09-11)


### ⚠ BREAKING CHANGES

* Refactored the interface for consistency and adding in support for Resources ([#13](https://github.com/cccteam/access/issues/13))

### Features

* Implement Resources in Casbin ([#13](https://github.com/cccteam/access/issues/13)) ([0bbf51a](https://github.com/cccteam/access/commit/0bbf51a1c44d73e2c876b88c3bc169a06cc5db37))


### Code Refactoring

* Refactored the interface for consistency and adding in support for Resources ([#13](https://github.com/cccteam/access/issues/13)) ([0bbf51a](https://github.com/cccteam/access/commit/0bbf51a1c44d73e2c876b88c3bc169a06cc5db37))

## [0.1.4](https://github.com/cccteam/access/compare/v0.1.3...v0.1.4) (2024-09-10)


### Features

* Move resource type to acesstype package ([#17](https://github.com/cccteam/access/issues/17)) ([ef4cb59](https://github.com/cccteam/access/commit/ef4cb5965ae343aa50d4d8be6ad21a6d848935aa))

## [0.1.3](https://github.com/cccteam/access/compare/v0.1.2...v0.1.3) (2024-08-30)


### Features

* Implement resource store ([#10](https://github.com/cccteam/access/issues/10)) ([ba58817](https://github.com/cccteam/access/commit/ba58817e15a4985811fec3a73345b05a2505ad09))

## [0.1.2](https://github.com/cccteam/access/compare/v0.1.1...v0.1.2) (2024-08-29)


### Features

* Implementation of resourceset ([#9](https://github.com/cccteam/access/issues/9)) ([871dcf4](https://github.com/cccteam/access/commit/871dcf414b04b1bd57ee333863b1900694a5a446))
* New accesstypes package ([#7](https://github.com/cccteam/access/issues/7)) ([b7d703b](https://github.com/cccteam/access/commit/b7d703b2ca8ac7143865450e38a73912abaaa765))

## [0.1.1](https://github.com/cccteam/access/compare/v0.1.0...v0.1.1) (2024-08-27)


### Bug Fixes

* Fix spelling issue ([#4](https://github.com/cccteam/access/issues/4)) ([bae69ab](https://github.com/cccteam/access/commit/bae69ab38148470927d0494fcf8d5eca72e3ae3d))

## 0.1.0 (2024-08-27)


### Features

* Initial release ([#3](https://github.com/cccteam/access/issues/3)) ([2ecf15f](https://github.com/cccteam/access/commit/2ecf15f12ddf185ff803084eab1a94ce90e60ca4))
* Update README ([#1](https://github.com/cccteam/access/issues/1)) ([78d919b](https://github.com/cccteam/access/commit/78d919b52c39ba0f264ab4682479107f43ae67a1))
