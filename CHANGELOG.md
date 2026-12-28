# Changelog

## [0.7.0](https://github.com/sosheskaz/swys/compare/v0.6.0...v0.7.0) (2026-12-28)


### Features

* **cert:** report connection outcomes as JSON ([#338](https://github.com/sosheskaz/swys/issues/338)) ([a09085f](https://github.com/sosheskaz/swys/commit/a09085f20c1b6a53fa50c82b912373d173f9eb2f))
* **quic:** distinguish unanswered QUIC attempts from incomplete handshakes ([#339](https://github.com/sosheskaz/swys/issues/339)) ([a939ac0](https://github.com/sosheskaz/swys/commit/a939ac0430146ad1999fdb4f85d4687b165eaa56))
* **quic:** start with 1200-byte packets and support custom initial sizes ([#335](https://github.com/sosheskaz/swys/issues/335)) ([d2001d7](https://github.com/sosheskaz/swys/commit/d2001d73e0ba3c9efa450df6b9a967aa387e576b))


### Bug Fixes

* **http:** omit TLS verification results for incomplete handshakes ([#337](https://github.com/sosheskaz/swys/issues/337)) ([9a6b4d0](https://github.com/sosheskaz/swys/commit/9a6b4d08a7d1d7a2355b3406b64c8d54495a2a02))
* **http:** report request errors once with JSON output ([#336](https://github.com/sosheskaz/swys/issues/336)) ([aa24fcc](https://github.com/sosheskaz/swys/commit/aa24fccae724cbe47dc0622432b87c98203b3c3f))

## [0.6.0](https://github.com/sosheskaz/swys/compare/v0.5.2...v0.6.0) (2026-12-27)


### ⚠ BREAKING CHANGES

* **crpc:** swys crpc --list, --describe and --template no longer take a value. Put the URL first, then the target: swys crpc https://HOST SERVICE --list
* **grpc:** swys grpc --list, --describe and --template no longer take a value. Put HOST:PORT first, then the target: swys grpc HOST:PORT SERVICE --list

### Features

* **cert:** inspect peer certificates over QUIC ([#292](https://github.com/sosheskaz/swys/issues/292)) ([8551815](https://github.com/sosheskaz/swys/commit/85518159371323f214f4c3bfd2837d149eddafba))
* **config:** share HTTP negotiation defaults across commands ([#288](https://github.com/sosheskaz/swys/issues/288)) ([f6d84f7](https://github.com/sosheskaz/swys/commit/f6d84f7491b6a6bddb8fae062e74b71392f6e99e))
* **config:** support TOML defaults and environment overrides ([#281](https://github.com/sosheskaz/swys/issues/281)) ([71bd423](https://github.com/sosheskaz/swys/commit/71bd42361c776daa14201b5b10b09f5eb4fff746))
* **crpc:** select discovery modes with boolean flags ([#321](https://github.com/sosheskaz/swys/issues/321)) ([2dd270a](https://github.com/sosheskaz/swys/commit/2dd270afb2030e8ab5c77b15fa88c523a3166c49))
* **crpc:** support HTTP version selection for Connect RPC ([#290](https://github.com/sosheskaz/swys/issues/290)) ([c61a909](https://github.com/sosheskaz/swys/commit/c61a9094946576de169daedb1f6525e15642285f))
* **dns:** support HTTP version selection for DNS over HTTPS ([#289](https://github.com/sosheskaz/swys/issues/289)) ([57f9591](https://github.com/sosheskaz/swys/commit/57f95919fc31a05dff00d0559cb27291918f87ef))
* **dns:** support native DNS over QUIC ([#293](https://github.com/sosheskaz/swys/issues/293)) ([4fb66e7](https://github.com/sosheskaz/swys/commit/4fb66e75c1c494cb76febf9e0f746340cf38bb72))
* **grpc:** discover protosets without HOST:PORT ([#317](https://github.com/sosheskaz/swys/issues/317)) ([1e0d2ea](https://github.com/sosheskaz/swys/commit/1e0d2ea7f297299d38d848badb74fc14c94f9fa6))
* **grpc:** select discovery modes with boolean flags ([#318](https://github.com/sosheskaz/swys/issues/318)) ([3658389](https://github.com/sosheskaz/swys/commit/3658389d95ffd6cf4ed47fbe5d7d2348c2e91585))
* **help:** show one config line per configurable flag ([#300](https://github.com/sosheskaz/swys/issues/300)) ([1acbc81](https://github.com/sosheskaz/swys/commit/1acbc815f8b839cc11a31d85335765e30387375c))
* **http:** add HTTP version selection and rest alias ([#277](https://github.com/sosheskaz/swys/issues/277)) ([d23357b](https://github.com/sosheskaz/swys/commit/d23357b3fdd067f51672b94abaa96c6339d7160d))
* **http:** negotiate HTTP/3 with fullauto ([#282](https://github.com/sosheskaz/swys/issues/282)) ([b53a654](https://github.com/sosheskaz/swys/commit/b53a654b67c483f7e45c32a28fdcfb5dd418eb3f))
* **http:** share optional HTTP/3 discovery hints ([#291](https://github.com/sosheskaz/swys/issues/291)) ([bb62459](https://github.com/sosheskaz/swys/commit/bb62459711eea74e7b37c3ed6fe3a50056947bd4))
* **http:** support HTTP/3 over QUIC ([#278](https://github.com/sosheskaz/swys/issues/278)) ([27e0173](https://github.com/sosheskaz/swys/commit/27e017308a2cad21b847cc57f977e946cbf76fa0))
* **net:** exchange raw bytes over experimental QUIC streams ([#298](https://github.com/sosheskaz/swys/issues/298)) ([e526ecf](https://github.com/sosheskaz/swys/commit/e526ecf05bda23899aa597538fdad0a82d8b0250))


### Bug Fixes

* **config:** distinguish FreeBSD UFS cleanup from concurrent edits ([#314](https://github.com/sosheskaz/swys/issues/314)) ([9f184c3](https://github.com/sosheskaz/swys/commit/9f184c36df7117b0dfb382df301b961b43d7792d))
* **quic:** let the dial context own the handshake deadline ([#312](https://github.com/sosheskaz/swys/issues/312)) ([de899fa](https://github.com/sosheskaz/swys/commit/de899fa0899f85a543b05088bc0cf99433e8b2b6))


### Dependencies

* **go:** update module codeberg.org/miekg/dns to v0.6.158 ([#286](https://github.com/sosheskaz/swys/issues/286)) ([c7016fd](https://github.com/sosheskaz/swys/commit/c7016fdf58743a67e2351f01812cf2dfb67391ae))
* **go:** update module github.com/yuin/goldmark/v2 to v2.2.0 ([#303](https://github.com/sosheskaz/swys/issues/303)) ([84b54ee](https://github.com/sosheskaz/swys/commit/84b54eeb5de4cd70045b9724583d2753045e18c7))
* **go:** update module golang.org/x/crypto to v0.62.0 ([#305](https://github.com/sosheskaz/swys/issues/305)) ([acd6998](https://github.com/sosheskaz/swys/commit/acd69982dc9e5ce619991bced5c11c1ecfda9a5b))
* **go:** update module google.golang.org/grpc to v1.86.0 ([#269](https://github.com/sosheskaz/swys/issues/269)) ([6c103d3](https://github.com/sosheskaz/swys/commit/6c103d37524c1d1086a5cf841b519a72a7d9246b))

## [0.5.2](https://github.com/sosheskaz/swys/compare/v0.5.1...v0.5.2) (2026-12-16)


### Bug Fixes

* **aes:** accept authenticated OpenPGP padding ([#193](https://github.com/sosheskaz/swys/issues/193)) ([8a959bd](https://github.com/sosheskaz/swys/commit/8a959bd0a47689f8cc43b1a91c81922f5bada0ea))
* **aes:** honor Tink parameters when selecting decryption keys ([#196](https://github.com/sosheskaz/swys/issues/196)) ([d7bf895](https://github.com/sosheskaz/swys/commit/d7bf89537963d8da277c7235ea6407b9769901e5))
* **cert:** preserve encoded key boundaries and certificate fingerprints ([#204](https://github.com/sosheskaz/swys/issues/204)) ([d4b13bd](https://github.com/sosheskaz/swys/commit/d4b13bde92a9c293a3e86e172670979ae1921b28))
* **cli:** bound completion registrations across command trees ([#210](https://github.com/sosheskaz/swys/issues/210)) ([5c21250](https://github.com/sosheskaz/swys/commit/5c21250ba77bdfa380868899082051f6e359f7d8))
* **cli:** redact unsafe diagnostics and unblock Windows pipe reads ([#211](https://github.com/sosheskaz/swys/issues/211)) ([b3f3377](https://github.com/sosheskaz/swys/commit/b3f3377f26bb0dceca9b8baab961279a44c081e3))
* **crpc:** protect request files and defer streaming output ([#208](https://github.com/sosheskaz/swys/issues/208)) ([cf9de0d](https://github.com/sosheskaz/swys/commit/cf9de0d29a220b1def6c8ec561d958f79f88c274))
* **dns:** account for HTTP cache age in DNS-over-HTTPS answers ([#199](https://github.com/sosheskaz/swys/issues/199)) ([61d3928](https://github.com/sosheskaz/swys/commit/61d39281cda53c44191e9514b0ac116ac90544dc))
* **dns:** match response questions using wire label identity ([#197](https://github.com/sosheskaz/swys/issues/197)) ([3d69028](https://github.com/sosheskaz/swys/commit/3d6902886b12763b5f90bcc17ac2b7d7f2020264))
* **dns:** query explicit resolvers in parallel under one deadline ([#198](https://github.com/sosheskaz/swys/issues/198)) ([f831582](https://github.com/sosheskaz/swys/commit/f8315826a4c06d326eb20c5c187988376b708d9c))
* **dns:** stop crafted DNS responses from crashing direct lookups ([baa31de](https://github.com/sosheskaz/swys/commit/baa31de23a70f32e16c5673738c7be34c627910f))
* **grpc:** decode response extensions with the command schema ([#200](https://github.com/sosheskaz/swys/issues/200)) ([3cc186b](https://github.com/sosheskaz/swys/commit/3cc186ba4513ca35464332e5a82b6aad5ac959fc))
* **http:** cancel streaming uploads at the request deadline ([#194](https://github.com/sosheskaz/swys/issues/194)) ([2174f1f](https://github.com/sosheskaz/swys/commit/2174f1fa404fa598b371eb0a941c6a8c2681b258))
* **http:** enforce redirect credential and body policies ([#192](https://github.com/sosheskaz/swys/issues/192)) ([eaaf2ab](https://github.com/sosheskaz/swys/commit/eaaf2ab61d93f4af06bffbe421ffc0c635c6d891))
* **io:** honor cancellation during file preparation ([#206](https://github.com/sosheskaz/swys/issues/206)) ([01314d0](https://github.com/sosheskaz/swys/commit/01314d057ff3f234e5be0e2394d94fce9d771f44))
* **io:** stop --output from overwriting a file the command is reading ([#207](https://github.com/sosheskaz/swys/issues/207)) ([8f791b0](https://github.com/sosheskaz/swys/commit/8f791b0015326f374284024434970c8fbcf0b346))
* **net:** apply drain limits to receive-only listeners ([#191](https://github.com/sosheskaz/swys/issues/191)) ([bb5e63f](https://github.com/sosheskaz/swys/commit/bb5e63fcd93c1ccd8097517cd1910fe69be350fb))
* **net:** preserve the local address of UDP replies ([#209](https://github.com/sosheskaz/swys/issues/209)) ([d4ce214](https://github.com/sosheskaz/swys/commit/d4ce21431146b3f672e30753273ba1a16688810a))
* **net:** scope TLS configuration to each proxy and origin ([#195](https://github.com/sosheskaz/swys/issues/195)) ([4e62fcf](https://github.com/sosheskaz/swys/commit/4e62fcf0b80761a552c3b627ce4b29908e5f224e))
* **tls:** reject explicitly empty trust inputs ([#190](https://github.com/sosheskaz/swys/issues/190)) ([ec58242](https://github.com/sosheskaz/swys/commit/ec582425dd147618a61fdb46edac7f36fb21c98a))


### Dependencies

* **go:** update codeberg.org/miekg/dns to v0.6.150 ([baa31de](https://github.com/sosheskaz/swys/commit/baa31de23a70f32e16c5673738c7be34c627910f))
* **go:** update module connectrpc.com/connect/v2 to v2.1.0 ([#256](https://github.com/sosheskaz/swys/issues/256)) ([304c714](https://github.com/sosheskaz/swys/commit/304c714beb73f13f56685ccef2ef881826d7ce3d))
* **go:** update module connectrpc.com/connect/v2 to v2.2.0 ([#264](https://github.com/sosheskaz/swys/issues/264)) ([4ea6080](https://github.com/sosheskaz/swys/commit/4ea60806faa2c3bf8cfa52e8e75b3a4af060c43d))
* **go:** update module github.com/yuin/goldmark/v2 to v2.1.17 ([#260](https://github.com/sosheskaz/swys/issues/260)) ([2982834](https://github.com/sosheskaz/swys/commit/29828342fbb71a3f583336d735dc3880e43ed5b0))
* **go:** update module golang.org/x/crypto to v0.61.0 ([#244](https://github.com/sosheskaz/swys/issues/244)) ([ee10226](https://github.com/sosheskaz/swys/commit/ee102267d2fdd2e417bb7331b9b113b8541edad6))
* **go:** update module golang.org/x/net to v0.64.0 [security] ([#236](https://github.com/sosheskaz/swys/issues/236)) ([e0e678a](https://github.com/sosheskaz/swys/commit/e0e678ad29ced8d770861f5811cc9fcc4abd7a5b))
* **go:** update module golang.org/x/net to v0.65.0 ([#248](https://github.com/sosheskaz/swys/issues/248)) ([a3dd835](https://github.com/sosheskaz/swys/commit/a3dd835aaae07ea78097801fab7cf29169129070))
* **go:** update module golang.org/x/sys to v0.51.0 ([#231](https://github.com/sosheskaz/swys/issues/231)) ([575fc2c](https://github.com/sosheskaz/swys/commit/575fc2cc7083f82b2b45690d2ddee3d9f150d1dc))
* **go:** update module google.golang.org/grpc to v1.85.1 ([#250](https://github.com/sosheskaz/swys/issues/250)) ([2392e2d](https://github.com/sosheskaz/swys/commit/2392e2dc4b05a41b1676a8e35d794782e2deced9))

## [0.5.1](https://github.com/sosheskaz/swys/compare/v0.5.0...v0.5.1) (2026-12-09)


### Bug Fixes

* **cert:** verify the supplied certificate chain ([#213](https://github.com/sosheskaz/swys/issues/213)) ([8146036](https://github.com/sosheskaz/swys/commit/8146036fbe74a795a0c94d3b53d6a50f7121daf8))
* **cli:** keep command arguments out of shell completion logs ([#203](https://github.com/sosheskaz/swys/issues/203)) ([73ea7d4](https://github.com/sosheskaz/swys/commit/73ea7d4dd71f1fbdb78ce37d3f76e50ac8873bd5))
* **help:** terminate wrapped pagers on cancellation ([#212](https://github.com/sosheskaz/swys/issues/212)) ([97b70aa](https://github.com/sosheskaz/swys/commit/97b70aa3f2b10f5360711cd84a7c058fc46de96e))
* **io:** enforce private permissions on named key pipes ([#214](https://github.com/sosheskaz/swys/issues/214)) ([574ab21](https://github.com/sosheskaz/swys/commit/574ab217e5bfd697bda9cd09ad6c9fc45126c6f2))
* **rpc:** bound descriptor decoding before allocation ([#205](https://github.com/sosheskaz/swys/issues/205)) ([15473e8](https://github.com/sosheskaz/swys/commit/15473e8bcb56b0d5089521cf4a619fc2be200f67))
* **rpc:** validate reflection responses and version fallback ([#201](https://github.com/sosheskaz/swys/issues/201)) ([de75803](https://github.com/sosheskaz/swys/commit/de75803b51a9b2905dfa484bdda9925c26290667))


### Dependencies

* **go:** update dependency go to v1.27.5 ([#218](https://github.com/sosheskaz/swys/issues/218)) ([be06bd1](https://github.com/sosheskaz/swys/commit/be06bd1729693f094c38f32e2c6ef2613b7ff179))
* **go:** update Goldmark to v2.1.16 ([#186](https://github.com/sosheskaz/swys/issues/186)) ([b181bf2](https://github.com/sosheskaz/swys/commit/b181bf209553214f1a50d47329291f5a275a6fb9))
* **go:** update miekg/dns to v0.6.148 ([#187](https://github.com/sosheskaz/swys/issues/187)) ([c75d167](https://github.com/sosheskaz/swys/commit/c75d167ef64ecb7d5dc5db69846011cd4ecafb21))
* **go:** update module golang.org/x/net to v0.63.0 ([#183](https://github.com/sosheskaz/swys/issues/183)) ([61762be](https://github.com/sosheskaz/swys/commit/61762be38dc9362c671f2f60590839d71b616d76))
* **go:** update module google.golang.org/grpc to v1.85.0 ([#167](https://github.com/sosheskaz/swys/issues/167)) ([432efbc](https://github.com/sosheskaz/swys/commit/432efbc7f1dd8c028c754239e4326f90dfab804b))
* **go:** update pflag to v1.1.0 ([#185](https://github.com/sosheskaz/swys/issues/185)) ([e2e57fd](https://github.com/sosheskaz/swys/commit/e2e57fdf00c3bca2c644bbdac4332147459ef612))
* **go:** update x/crypto to v0.59.0 with OpenSSH compatibility ([#179](https://github.com/sosheskaz/swys/issues/179)) ([22effef](https://github.com/sosheskaz/swys/commit/22effef71384e82f653b4107aab78b688fe9ab5a))

## [0.5.0](https://github.com/sosheskaz/swys/compare/v0.4.1...v0.5.0) (2026-10-30)


### Features

* complete -d with request templates and add grpc --template ([#121](https://github.com/sosheskaz/swys/issues/121)) ([ac45e87](https://github.com/sosheskaz/swys/commit/ac45e87ea9d6743f840a55262ca93419f6aea038))


### Bug Fixes

* **crpc:** complete only lines that execution accepts ([#152](https://github.com/sosheskaz/swys/issues/152)) ([cf1d821](https://github.com/sosheskaz/swys/commit/cf1d821ac74227d98b30b8aa304a841f2a6517be))
* **grpc:** complete only lines that execution accepts ([#150](https://github.com/sosheskaz/swys/issues/150)) ([2451fcc](https://github.com/sosheskaz/swys/commit/2451fcce351dce9faa4c104ed1b099f4980bac1f))


### Dependencies

* **go:** update module golang.org/x/net to v0.62.0 [security] ([#162](https://github.com/sosheskaz/swys/issues/162)) ([3221de0](https://github.com/sosheskaz/swys/commit/3221de0806f83cf887fa491a7b3fd4a0f593ea77))

## [0.4.1](https://github.com/sosheskaz/swys/compare/v0.4.0...v0.4.1) (2026-10-24)


### Bug Fixes

* **asym:** show invalid bytes in diagnostic values as \xNN instead of U+FFFD ([#132](https://github.com/sosheskaz/swys/issues/132)) ([2524fae](https://github.com/sosheskaz/swys/commit/2524fae369d2f065172153b37e015189513e0dc5))
* escape C1 and bidi controls in crpc and http JSON output ([#133](https://github.com/sosheskaz/swys/issues/133)) ([b56eaeb](https://github.com/sosheskaz/swys/commit/b56eaeb16c7a0387e0815e17afbcd76ac207388f))
* escape C1 and bidi controls in remaining JSON and protobuf text output ([#142](https://github.com/sosheskaz/swys/issues/142)) ([41cf9f1](https://github.com/sosheskaz/swys/commit/41cf9f19207ae200ccd4d77cb08c55e9285c2e00))
* **grpc:** reject invalid service names in reflection listings ([#143](https://github.com/sosheskaz/swys/issues/143)) ([7207858](https://github.com/sosheskaz/swys/commit/7207858c020ef2d015bcc443f5673f32093b3efa))
* **help:** preserve non-UTF-8 PAGER bytes in pager argv ([#115](https://github.com/sosheskaz/swys/issues/115)) ([f5ccd50](https://github.com/sosheskaz/swys/commit/f5ccd500804cbb8edc650d8b8cbf2bd01acb2762))
* **password:** report cancellation that interrupts Windows password command setup ([#141](https://github.com/sosheskaz/swys/issues/141)) ([bebf7fd](https://github.com/sosheskaz/swys/commit/bebf7fd97f5a15a18a6e425f7ea5a01d8aff1b24))
* **password:** report SIGSTOP-stopped password commands on FreeBSD ([#112](https://github.com/sosheskaz/swys/issues/112)) ([22781c7](https://github.com/sosheskaz/swys/commit/22781c7c077ef69f0bf538da75a5a09bd5943449))
* **password:** report suspension when any supplier process stops ([#116](https://github.com/sosheskaz/swys/issues/116)) ([e7caf2c](https://github.com/sosheskaz/swys/commit/e7caf2c932bab6e3928dd2cff200e5d4893e6d59))


### Dependencies

* **go:** update module github.com/yuin/goldmark/v2 to v2.1.8 ([#126](https://github.com/sosheskaz/swys/issues/126)) ([bf0d820](https://github.com/sosheskaz/swys/commit/bf0d820f99f08c509a08c979310e70369679e4fb))

## [0.4.0](https://github.com/sosheskaz/swys/compare/v0.3.2...v0.4.0) (2026-10-22)


### Features

* add --auth-* credential flags to http, grpc, and crpc ([#93](https://github.com/sosheskaz/swys/issues/93)) ([6abf9e6](https://github.com/sosheskaz/swys/commit/6abf9e64a9ad97c999a58da7df405412cfd77167))
* **cert:** choose SNI for cert connect ([#84](https://github.com/sosheskaz/swys/issues/84)) ([e2fa63d](https://github.com/sosheskaz/swys/commit/e2fa63d25deabc89a76646b096f7a8193af13445))
* **cert:** choose trust roots for cert connect ([#83](https://github.com/sosheskaz/swys/issues/83)) ([35778df](https://github.com/sosheskaz/swys/commit/35778dfbb82acdc5f22898bc9de51f6bad403f28))
* **cert:** resolve connection addresses for cert connect ([#89](https://github.com/sosheskaz/swys/issues/89)) ([3bf63db](https://github.com/sosheskaz/swys/commit/3bf63db99c5511ea29d6a3f5cda09988d4a7cf40))
* **cert:** set handshake options for cert connect ([#86](https://github.com/sosheskaz/swys/issues/86)) ([20bf214](https://github.com/sosheskaz/swys/commit/20bf214f8220d3fa59b9534e2cf7887405ce32dc))
* **net:** resolve connection addresses for net connect ([#88](https://github.com/sosheskaz/swys/issues/88)) ([191a22f](https://github.com/sosheskaz/swys/commit/191a22f77ea512d519b30c59900aa86c776664ed))


### Bug Fixes

* **grpc:** report the deadline when an invocation outlives --timeout ([#104](https://github.com/sosheskaz/swys/issues/104)) ([838df77](https://github.com/sosheskaz/swys/commit/838df77b1c41e576777c1f724a9a924d3b08db85))
* treat --insecure flags as permissions ([#96](https://github.com/sosheskaz/swys/issues/96)) ([285dff0](https://github.com/sosheskaz/swys/commit/285dff0721bf556659bc78cac1e1292fa731a537))


### Dependencies

* **go:** update module connectrpc.com/connect/v2 to v2.0.1 ([#81](https://github.com/sosheskaz/swys/issues/81)) ([e7f760d](https://github.com/sosheskaz/swys/commit/e7f760d67e34e86ec7af5eab90f08f4d5001749c))
* **go:** update module connectrpc.com/connect/v2 to v2.0.2 ([#107](https://github.com/sosheskaz/swys/issues/107)) ([023faa4](https://github.com/sosheskaz/swys/commit/023faa4b7b22f55201a86a75f25e5baa2f545325))
* **go:** update module github.com/tink-crypto/tink-go/v2 to v2.9.0 ([#109](https://github.com/sosheskaz/swys/issues/109)) ([a3c4307](https://github.com/sosheskaz/swys/commit/a3c4307bb2d5094af665dd8f3a78f7ac89502e2a))

## [0.3.2](https://github.com/sosheskaz/swys/compare/v0.3.1...v0.3.2) (2026-10-21)


### Bug Fixes

* **crpc:** end each reflection request before awaiting its reply ([#71](https://github.com/sosheskaz/swys/issues/71)) ([402c7e9](https://github.com/sosheskaz/swys/commit/402c7e9ca499e1ac411bca594ad3c34dfe92fe72))
* **grpc:** accept mixed-case metadata keys ([#72](https://github.com/sosheskaz/swys/issues/72)) ([20d529e](https://github.com/sosheskaz/swys/commit/20d529e4d7bb3b2c39156cc9ad82185821f31fab))
* **grpc:** omit header value from malformed metadata errors ([#73](https://github.com/sosheskaz/swys/issues/73)) ([3ea1cca](https://github.com/sosheskaz/swys/commit/3ea1cca883560e5d16e16e79d1aa47fd21e71b24))

## [0.3.1](https://github.com/sosheskaz/swys/compare/v0.3.0...v0.3.1) (2026-10-20)


### Bug Fixes

* **crpc:** reflect over the Connect protocol ([#68](https://github.com/sosheskaz/swys/issues/68)) ([7128a87](https://github.com/sosheskaz/swys/commit/7128a878b0a73907d3e0659554f8074ba024a419))


### Dependencies

* **go:** update dependency go to v1.27.3 ([#65](https://github.com/sosheskaz/swys/issues/65)) ([a10e8ff](https://github.com/sosheskaz/swys/commit/a10e8ff939416d88d85b9473e2eab701d96b00ba))
* **go:** update module golang.org/x/crypto to v0.58.0 ([#62](https://github.com/sosheskaz/swys/issues/62)) ([d7333c4](https://github.com/sosheskaz/swys/commit/d7333c4480ba7864811bd2268bf47a473e685d78))
* **go:** update module golang.org/x/net to v0.61.0 ([#63](https://github.com/sosheskaz/swys/issues/63)) ([2fd7cbe](https://github.com/sosheskaz/swys/commit/2fd7cbe48c422136ae11d520273a3a1a0e978213))

## [0.3.0](https://github.com/sosheskaz/swys/compare/v0.2.1...v0.3.0) (2026-10-14)


### ⚠ BREAKING CHANGES

* **cert:** remove CA flags and JSON verification from cert inspect ([#48](https://github.com/sosheskaz/swys/issues/48))

### Features

* **crpc:** add Connect RPC calls, streaming, and discovery ([#43](https://github.com/sosheskaz/swys/issues/43)) ([dffc2ec](https://github.com/sosheskaz/swys/commit/dffc2ec00cc4403a461f73d9287b2a0781a49aac))


### Bug Fixes

* **cert:** remove CA flags and JSON verification from cert inspect ([#48](https://github.com/sosheskaz/swys/issues/48)) ([8dd9eba](https://github.com/sosheskaz/swys/commit/8dd9eba57907bb59a80c869fae68331365546931))


### Dependencies

* **go:** update module golang.org/x/sys to v0.49.0 ([#54](https://github.com/sosheskaz/swys/issues/54)) ([34a5783](https://github.com/sosheskaz/swys/commit/34a5783fd4918bf97596f3cc2519b785ceaa302c))

## [0.2.1](https://github.com/sosheskaz/swys/compare/v0.2.0...v0.2.1) (2026-10-12)


### Bug Fixes

* **net:** document encrypted exchange between two machines ([#41](https://github.com/sosheskaz/swys/issues/41)) ([028bf3d](https://github.com/sosheskaz/swys/commit/028bf3d0135a3b6e3b2aa230331922dc2243210f))


### Dependencies

* **go:** update module codeberg.org/miekg/dns to v0.6.118 ([#40](https://github.com/sosheskaz/swys/issues/40)) ([e04be9f](https://github.com/sosheskaz/swys/commit/e04be9f8bdf1b6c27b4ce3956dbe6e7747f490d1))

## [0.2.0](https://github.com/sosheskaz/swys/compare/v0.1.0...v0.2.0) (2026-10-09)


### Features

* **cert:** accept inline CA certificate data ([#24](https://github.com/sosheskaz/swys/issues/24)) ([f1933fc](https://github.com/sosheskaz/swys/commit/f1933fc3753e98845c00a74fc0fdce1feb19e596))
* **cli:** add rich text reports and plain output ([#25](https://github.com/sosheskaz/swys/issues/25)) ([1111a66](https://github.com/sosheskaz/swys/commit/1111a66cbfa710e50e05f694eb275f859f670816))
* **dns:** support multiple resolvers anywhere in arguments ([#28](https://github.com/sosheskaz/swys/issues/28)) ([b5173ee](https://github.com/sosheskaz/swys/commit/b5173ee20dba6cfbba29812aa13cf6bfcdbbb592))
* **skill:** add version-coupled agent instructions ([#29](https://github.com/sosheskaz/swys/issues/29)) ([b88a8b4](https://github.com/sosheskaz/swys/commit/b88a8b44941858519aa0155ed8cbe60f69bd2bff))


### Bug Fixes

* **help:** stop wrapping plain output and preserve Markdown validation ([#26](https://github.com/sosheskaz/swys/issues/26)) ([559672e](https://github.com/sosheskaz/swys/commit/559672ea2b44965ef5bdca1a2c51533d0489d141))


### Dependencies

* **go:** resolve security findings with Go 1.27.2 and golang.org/x/net v0.60.0 ([8a0790f](https://github.com/sosheskaz/swys/commit/8a0790f4931ac2786ba3c27fab2868189783bb8e))
* **go:** update module github.com/protonmail/gopenpgp/v3 to v3.5.2 ([#15](https://github.com/sosheskaz/swys/issues/15)) ([09bc6a1](https://github.com/sosheskaz/swys/commit/09bc6a138b9c471928a122e688d9541b9500dae3))

## 0.1.0 (2026-10-06)

SwYS is a sysadmin's Swiss Army knife: a single command-line tool for networking, protocols, cryptography, and X.509 operations. This first public release brings the project's existing capabilities together under the `swys` command.

### Networking and protocols

- Connect or listen over TCP, TLS, and UDP. TCP and TLS drain both directions by default, half-close sending on input EOF, and support receive-only pipelines.
- Resolve names with the system resolver or a selected DNS server, including DNS over TLS and HTTPS.
- Make HTTP requests with request bodies, headers, custom hostname resolution, TLS credentials, and optional tracing.
- Discover gRPC services through reflection or local schemas, invoke unary methods, and complete service and method names from the schema.

### Certificates and keys

- Inspect PEM and DER certificates, retrieve certificates from TLS endpoints, select a certificate or chain, and export text, JSON, or PEM with optional output encoding.
- Generate Ed25519, ECDSA, or RSA keys; inspect, convert, and derive public keys, including supported OpenSSH key inputs.
- Create certificates directly from keys or sign certificate requests with a CA. Verify certificate chains offline and check certificate, key, and CSR matches.

### Encryption and checksums

- Stream authenticated AES encryption and decryption using OpenPGP RFC 9580 AES-GCM by default, with native Tink AES-GCM-HKDF streams available explicitly.
- Encrypt with a raw AES key, a Tink keyset, or an OpenPGP password using Argon2id. Key readers detect supported raw and Tink key-container formats.
- Generate, inspect, and convert AES keys and keysets, and compute streaming checksums with `swys hash`.

### Command-line experience

- Embedded task guides, contextual shell completion, consistent common flags, and separate output selection, formatting, and encoding.
- Standard input/output streams, `-` stream operands, independently encoded supplemental credentials, private-file protections, and cancellation on interrupt or termination.
- Release archives for macOS, Linux, Windows, and FreeBSD on AMD64 and ARM64, with license notices and Bash, Zsh, and Fish completions. Linux container images target AMD64 and ARM64.

### Compatibility notes

- This is a pre-1.0 release; command interfaces may change in later releases.
- AES keys are 128 or 256 bits. Password decryption currently accepts Argon2-based OpenPGP password wrappers only, with unconditional resource limits.
- Streaming decryption releases authenticated chunks as they complete. A later authentication failure can leave earlier verified plaintext in the output; success requires final authentication and end of input.
- gRPC invocation currently supports unary methods. Older project-specific ciphertext formats, raw GCM, and CBC are not supported by this release.
