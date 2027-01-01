# Changelog

Rendered by CI and committed back at the end of a release -- do not edit by
hand. Release notes also appear on the GitHub Releases page, one per tag.

## [2.1.39](https://github.com/hyperi-io/culvert/compare/v2.1.38...v2.1.39) (2027-01-01)

### Bug Fixes

* ship PyYAML 6.0.5 ([5fc3a22](https://github.com/hyperi-io/culvert/commit/5fc3a225baafa8fba28832bdb66d1de53cff80b4))

## [2.1.38](https://github.com/hyperi-io/culvert/compare/v2.1.37...v2.1.38) (2026-12-31)

### Bug Fixes

* correct isolation, TLS, CRL and revocation issues ([0f93d0a](https://github.com/hyperi-io/culvert/commit/0f93d0a323c53d308e299823c5dbb204d336131a))
* **deps:** update actions/create-github-app-token action to v3.5.0 ([#176](https://github.com/hyperi-io/culvert/issues/176)) ([9d31978](https://github.com/hyperi-io/culvert/commit/9d31978891777aeafeca7dec1d7e06ed4a4d82ba))
* **deps:** update dependency ubuntu to v26 ([#177](https://github.com/hyperi-io/culvert/issues/177)) ([9383eaa](https://github.com/hyperi-io/culvert/commit/9383eaa6ed413090a8d6e5f0259b5618940a17a0))
* keep the server's keys and write key files whole ([abfa4c9](https://github.com/hyperi-io/culvert/commit/abfa4c92f7816172d9ec5cadb1a9c37ac3656af0))
* log to the container's output by default ([cad8147](https://github.com/hyperi-io/culvert/commit/cad814780e1e3554ccb32c25de2cfb4c8bf2dada))
* mask secret arguments with the standard token ([e8d31e1](https://github.com/hyperi-io/culvert/commit/e8d31e133c7c568ddc5d9fab919089e0c850de9a))
* move to scalo 2.32.64 and its public metrics API ([5465d9c](https://github.com/hyperi-io/culvert/commit/5465d9c0f2c1dc4045976526ce7ef591ba1c4222)), closes [#139](https://github.com/hyperi-io/culvert/issues/139)

## [2.1.37](https://github.com/hyperi-io/culvert/compare/v2.1.36...v2.1.37) (2026-12-24)

### Bug Fixes

* end only the revoked client's sessions ([0cb70db](https://github.com/hyperi-io/culvert/commit/0cb70dbd7841c236ca0bcda75841178bc5cc8061))
* **network:** keep one copy of each rule across restarts ([b87963f](https://github.com/hyperi-io/culvert/commit/b87963f937a015e52f8360c2bc846fcb6fa61dbc))
* **oauth2:** start the OIDC helper after OpenVPN ([4bdc70c](https://github.com/hyperi-io/culvert/commit/4bdc70c8eb12a481138d61d10823a19be899c373)), closes [#135](https://github.com/hyperi-io/culvert/issues/135)
* **oauth2:** warn when a sign-in gate is off ([155ec56](https://github.com/hyperi-io/culvert/commit/155ec56f3799130213b733984bffae077b27e9de))
* sign with SHA-384 and start without a CRL ([2bb699a](https://github.com/hyperi-io/culvert/commit/2bb699ab38ba29686fb47985b086cb4197899ada))
* **test:** run iptables and wg without stubs ([0ee64a1](https://github.com/hyperi-io/culvert/commit/0ee64a1fa37cb3b8335b51bef7b912e4efd0cc85)), closes [#138](https://github.com/hyperi-io/culvert/issues/138)

## [2.1.36](https://github.com/hyperi-io/culvert/compare/v2.1.35...v2.1.36) (2026-12-23)

### Bug Fixes

* **docker:** start WireGuard without the host's AppArmor profiles ([1044b90](https://github.com/hyperi-io/culvert/commit/1044b90aa98a26588ce035b5d3f6d62b5d2c2fc1))
* **wireguard:** run WireGuard on several pods ([#164](https://github.com/hyperi-io/culvert/issues/164)) ([2c818e1](https://github.com/hyperi-io/culvert/commit/2c818e1ad5645e5459b286562a11cc5dbfa08d20))

## [2.1.35](https://github.com/hyperi-io/culvert/compare/v2.1.34...v2.1.35) (2026-12-23)

### Bug Fixes

* **deps:** update openvpn-auth-oauth2 to 2.4.0 ([#156](https://github.com/hyperi-io/culvert/issues/156)) ([024357c](https://github.com/hyperi-io/culvert/commit/024357c95d4094d071a6dc83460f9e05983ff021))
* **k8s:** run OpenVPN on several pods ([#162](https://github.com/hyperi-io/culvert/issues/162)) ([f7b0c08](https://github.com/hyperi-io/culvert/commit/f7b0c08a56f962d1ae2200e9dd871ff10942fa8c))
* **network:** return replies to unrouted admins ([#163](https://github.com/hyperi-io/culvert/issues/163)) ([c186b06](https://github.com/hyperi-io/culvert/commit/c186b06343d81fcbdd67e12ffff192f274279fdd))

## [2.1.34](https://github.com/hyperi-io/culvert/compare/v2.1.33...v2.1.34) (2026-12-22)

### Bug Fixes

* **deps:** move to scalo 2.32.49 and grippo 0.5.10 ([59b4e03](https://github.com/hyperi-io/culvert/commit/59b4e038f505f27737cf668c4fcda4c9fec81967))
* **deps:** update actions/create-github-app-token action to v3.4.0 ([03f012f](https://github.com/hyperi-io/culvert/commit/03f012fdd3ae028a00f23636f83b6e5468526f46))
* **deps:** update docker-images ([74603f0](https://github.com/hyperi-io/culvert/commit/74603f0dab0a8831d99758d4a6f9198f2a4d883a))

## [2.1.33](https://github.com/hyperi-io/culvert/compare/v2.1.32...v2.1.33) (2026-12-20)

### Bug Fixes

* **ci:** grant id-token write for release signing ([1d5fe46](https://github.com/hyperi-io/culvert/commit/1d5fe46cc78e01f87ba106cff25fff1a427a4c91))
* **ci:** take runners from the org map ([71d70c6](https://github.com/hyperi-io/culvert/commit/71d70c67c7e153b82797128292bcb1db73a2ae57))
* **cli:** one result line, routine logs at debug ([e6d7035](https://github.com/hyperi-io/culvert/commit/e6d703549ba3fb74c55a33ace34fd8732822c4d9))
* **crypto:** drop X25519 and default ChaCha20, label CNSA 1.0 ([af94763](https://github.com/hyperi-io/culvert/commit/af94763a3fdab2e3ad359065977b2379b04fdc2a))
* **deps:** move culvert to Python 3.15 ([3c545b2](https://github.com/hyperi-io/culvert/commit/3c545b211d828fd0a61e3d66dfa1e4881907e7f1))
* **docs:** fix the layout of three culvert diagrams ([458f977](https://github.com/hyperi-io/culvert/commit/458f97741e474e94368a2f863542e960d731529b))
* **docs:** refresh frontmatter on three diagrams ([b0cb71b](https://github.com/hyperi-io/culvert/commit/b0cb71b12a1128ddf95032434a0f0756c4a68ed1))
* keep client keys and bundles stable across a restart ([dc032b5](https://github.com/hyperi-io/culvert/commit/dc032b5c386056c9b58790186211ef26bc473628))
* **security:** gate WireGuard over HTTPS on a path prefix ([a52e42f](https://github.com/hyperi-io/culvert/commit/a52e42f69305c520ea58a63929af9649a1e9ae9b))
* **security:** match full inputs and cap reads ([#151](https://github.com/hyperi-io/culvert/issues/151)) ([58254b6](https://github.com/hyperi-io/culvert/commit/58254b60fe37f5dcc2a3a8b5321c3fa7c97b825e))
* **types:** drop the deployment contract's unused ty ignore ([32ccf4b](https://github.com/hyperi-io/culvert/commit/32ccf4bd4457d120332482b63dc19cc7e78fee9a))

## [2.1.32](https://github.com/hyperi-io/culvert/compare/v2.1.31...v2.1.32) (2026-11-27)

### Bug Fixes

* bind OIDC logins to the cert, drop sh -c ([ce6bb92](https://github.com/hyperi-io/culvert/commit/ce6bb92803f8b1e47429613b1e9eb584cc3100ce))
* update openvpn-auth-oauth2 to 2.3.3 ([ccc1a2b](https://github.com/hyperi-io/culvert/commit/ccc1a2b0acb7ca6f5540d7304207828ce9dbae5a))

## [2.1.31](https://github.com/hyperi-io/culvert/compare/v2.1.30...v2.1.31) (2026-11-25)

### Bug Fixes

* **deploy:** load ovpn DCO and pass deployment settings ([#126](https://github.com/hyperi-io/culvert/issues/126)) ([2b8f0a3](https://github.com/hyperi-io/culvert/commit/2b8f0a3be90910e0a84483e779052c75d1586a69))
* **deps:** take opentelemetry-api 1.45.2 for CVE-2026-126360 ([f6187e0](https://github.com/hyperi-io/culvert/commit/f6187e06bedc910af18b6a71721e8d976f2d8f00))
* **deps:** update nickfedor/watchtower Docker tag to v1.24.0 ([20700d0](https://github.com/hyperi-io/culvert/commit/20700d0976be6f616146d732390bb90d47054a1a))
* **deps:** update ubuntu:26.04 Docker digest to 6a06111 ([#112](https://github.com/hyperi-io/culvert/issues/112)) ([1820208](https://github.com/hyperi-io/culvert/commit/1820208a5652944b95cf42743c70a5b37d4ec7f4))
* **licences:** ship loguru's licence text ([#113](https://github.com/hyperi-io/culvert/issues/113)) ([194c384](https://github.com/hyperi-io/culvert/commit/194c384ee1a41dd7a83605832187db7ede3d9fea))

## [2.1.30](https://github.com/hyperi-io/culvert/compare/v2.1.29...v2.1.30) (2026-11-01)

### Bug Fixes

* check external PKI as a set, fix WireGuard naming and rollback, drain on SIGTERM ([#111](https://github.com/hyperi-io/culvert/issues/111)) ([a539dab](https://github.com/hyperi-io/culvert/commit/a539dab47522e42617e7cf94a14f9cfa0dbb3320))

## [2.1.29](https://github.com/hyperi-io/culvert/compare/v2.1.28...v2.1.29) (2026-10-31)

### Bug Fixes

* declare the repo classification as oss ([#104](https://github.com/hyperi-io/culvert/issues/104)) ([7443104](https://github.com/hyperi-io/culvert/commit/7443104cad92ed1703076d99852e67ce907407f3))
* detect two devices sharing one WireGuard key from peer endpoints ([#106](https://github.com/hyperi-io/culvert/issues/106)) ([f912779](https://github.com/hyperi-io/culvert/commit/f912779d3bce0a104ffcd2fab8310b7c4b6da91a))
* document EndpointFlapDetector's constructor ([#108](https://github.com/hyperi-io/culvert/issues/108)) ([efba41f](https://github.com/hyperi-io/culvert/commit/efba41fa4611f74cda76315f0c3179b1f4ebac34))
* fail liveness when a child dies and end a revoked client's live sessions ([#109](https://github.com/hyperi-io/culvert/issues/109)) ([7eeaab3](https://github.com/hyperi-io/culvert/commit/7eeaab345219927b1e87021c95837298439e26fb))
* run the test suite in parallel ([#105](https://github.com/hyperi-io/culvert/issues/105)) ([0b2c757](https://github.com/hyperi-io/culvert/commit/0b2c757046ad6224d3bfa05c813e9fe3d595b98f))
* serve WireGuard configs and the client zip from the download server ([#107](https://github.com/hyperi-io/culvert/issues/107)) ([44079a6](https://github.com/hyperi-io/culvert/commit/44079a6e32e84e262ebde9bedb82dc11c2015f78))

## [2.1.28](https://github.com/hyperi-io/culvert/compare/v2.1.27...v2.1.28) (2026-10-25)

### Bug Fixes

* **deps:** update nickfedor/watchtower Docker tag to v1.23.2 ([1f20226](https://github.com/hyperi-io/culvert/commit/1f20226a2b0cd4c23330add71101b83f310e8307))

## [2.1.27](https://github.com/hyperi-io/culvert/compare/v2.1.26...v2.1.27) (2026-10-22)

### Bug Fixes

* **security:** ship certifi 2026.10.19 in the image ([#101](https://github.com/hyperi-io/culvert/issues/101)) ([f9cd322](https://github.com/hyperi-io/culvert/commit/f9cd3228ebf4d778be87a06c87edacaa2565d61e))

## [2.1.26](https://github.com/hyperi-io/culvert/compare/v2.1.25...v2.1.26) (2026-10-22)

### Bug Fixes

* **deps:** update ubuntu:26.04 Docker digest to c098726 ([#98](https://github.com/hyperi-io/culvert/issues/98)) ([918249d](https://github.com/hyperi-io/culvert/commit/918249ddbf88ab511ee1c523ed19253a5ecee27b))
* pin the e2e nginx image by digest ([#97](https://github.com/hyperi-io/culvert/issues/97)) ([769d4a4](https://github.com/hyperi-io/culvert/commit/769d4a450c714d5924a83b491700f07dab86411b))
* remove test containers with their volumes ([#96](https://github.com/hyperi-io/culvert/issues/96)) ([40614d8](https://github.com/hyperi-io/culvert/commit/40614d87aa3d41806f32bd9d2c978610511bbbcc))
* **security:** update certifi to 2026.10.19 for PYSEC-2026-4320 ([#100](https://github.com/hyperi-io/culvert/issues/100)) ([4115a29](https://github.com/hyperi-io/culvert/commit/4115a29692ff7fa2d0188bf09b366a5293383bc0)), closes [#99](https://github.com/hyperi-io/culvert/issues/99)
* update openvpn-auth-oauth2 to 2.3.0 ([#99](https://github.com/hyperi-io/culvert/issues/99)) ([6944c0a](https://github.com/hyperi-io/culvert/commit/6944c0a0290d52d1ed0f2e42c8bd544e3869a669))

## [2.1.24](https://github.com/hyperi-io/culvert/compare/v2.1.23...v2.1.24) (2026-10-17)

### Bug Fixes

* declare the licence as an SPDX expression ([#92](https://github.com/hyperi-io/culvert/issues/92)) ([c894c3c](https://github.com/hyperi-io/culvert/commit/c894c3c37bd28b819499af63c91b0c1278780d86))
* rebuild on scalo 2.31.17 ([dbeac7d](https://github.com/hyperi-io/culvert/commit/dbeac7d91394917a361f265c20ab066e2caaabde))

## [2.1.23](https://github.com/hyperi-io/culvert/compare/v2.1.22...v2.1.23) (2026-10-15)

### Bug Fixes

* **deps:** move to scalo-py 2.31.15 and drop the us-east-1 fallback ([#91](https://github.com/hyperi-io/culvert/issues/91)) ([8ffddad](https://github.com/hyperi-io/culvert/commit/8ffddade9bd72146ef582a7298d9b1d9697572f8))
* **deps:** update nickfedor/watchtower Docker tag to v1.23.1 ([#90](https://github.com/hyperi-io/culvert/issues/90)) ([9fbd983](https://github.com/hyperi-io/culvert/commit/9fbd983a3dd9c1018b9b46a46cbcb79b5b465d38))

## [2.1.22](https://github.com/hyperi-io/culvert/compare/v2.1.21...v2.1.22) (2026-10-14)

### Bug Fixes

* **client:** reject client names ending in -proxy ([#88](https://github.com/hyperi-io/culvert/issues/88)) ([913708a](https://github.com/hyperi-io/culvert/commit/913708af1f2502785d849fb0c89afd924c387e20)), closes [#85](https://github.com/hyperi-io/culvert/issues/85) [#87](https://github.com/hyperi-io/culvert/issues/87)

## [2.1.21](https://github.com/hyperi-io/culvert/compare/v2.1.20...v2.1.21) (2026-10-14)

### Bug Fixes

* **client:** keep prefixed client names out of each other's files ([#84](https://github.com/hyperi-io/culvert/issues/84)) ([21386d4](https://github.com/hyperi-io/culvert/commit/21386d47c9295fc6b4edd3eb435e6ec40e63cd27))
* **client:** report stale issued configurations ([#86](https://github.com/hyperi-io/culvert/issues/86)) ([c97fc2e](https://github.com/hyperi-io/culvert/commit/c97fc2e387a025652231fa00a234c882bb79a1af))
* **client:** revoke everything a client was issued, hooks intact ([#85](https://github.com/hyperi-io/culvert/issues/85)) ([267cd27](https://github.com/hyperi-io/culvert/commit/267cd276f5716db49d9eab4ba22147c78a178d10))
* **deps:** update actions/create-github-app-token action to v3.3.0 ([#80](https://github.com/hyperi-io/culvert/issues/80)) ([70d9e2a](https://github.com/hyperi-io/culvert/commit/70d9e2ac5aacf5cbd7250994fd36c3ed55a1df7d))
* emit scalo's standard info gauge ([#82](https://github.com/hyperi-io/culvert/issues/82)) ([af846eb](https://github.com/hyperi-io/culvert/commit/af846ebba1802244019b1dc3cc0b38243c38e146))
* update openvpn-auth-oauth2 to 2.2.3 ([#75](https://github.com/hyperi-io/culvert/issues/75)) ([4a97579](https://github.com/hyperi-io/culvert/commit/4a975794513f22462e8f4f887f1a2c299d5ba363))

## [2.1.20](https://github.com/hyperi-io/culvert/compare/v2.1.19...v2.1.20) (2026-10-13)

### Bug Fixes

* send OTLP metrics to the endpoint culvert is configured with ([#79](https://github.com/hyperi-io/culvert/issues/79)) ([95bd0aa](https://github.com/hyperi-io/culvert/commit/95bd0aa7548ef4a593b4715441dca1342f59f7b3))

## [2.1.19](https://github.com/hyperi-io/culvert/compare/v2.1.18...v2.1.19) (2026-10-13)

### Bug Fixes

* **deps:** update dependency ruff to >=0.17,<0.18 ([#71](https://github.com/hyperi-io/culvert/issues/71)) ([27a50f5](https://github.com/hyperi-io/culvert/commit/27a50f517ef672d25e5526d1cefe157349083cb8))
* **deps:** update nickfedor/watchtower Docker tag to v1.23.0 ([#72](https://github.com/hyperi-io/culvert/issues/72)) ([2c69551](https://github.com/hyperi-io/culvert/commit/2c69551db7cbebba6b95c0dd6ecc36e62821495e))
* install culvert from the published chart ([#69](https://github.com/hyperi-io/culvert/issues/69)) ([14ffe57](https://github.com/hyperi-io/culvert/commit/14ffe5713016d404b25e5eac1fc38019da5dd763))
* let ty see the test imports and drop stale replica comments ([#70](https://github.com/hyperi-io/culvert/issues/70)) ([fd5a9ab](https://github.com/hyperi-io/culvert/commit/fd5a9abf0d8b887d935f769efba38db8458667f4))
* push process and runtime metrics over OTLP ([#77](https://github.com/hyperi-io/culvert/issues/77)) ([d80e69c](https://github.com/hyperi-io/culvert/commit/d80e69c44543b3ba32578418a55e2337505ed0ad)), closes [#76](https://github.com/hyperi-io/culvert/issues/76)
* read a missing pgrep or ip as VPN down ([#73](https://github.com/hyperi-io/culvert/issues/73)) ([f8973ff](https://github.com/hyperi-io/culvert/commit/f8973ff25a64fa9373288616dc811d5acd64528c))

## [2.1.18](https://github.com/hyperi-io/culvert/compare/v2.1.17...v2.1.18) (2026-10-09)

### Bug Fixes

* build the thin chart from contract v4 ([#68](https://github.com/hyperi-io/culvert/issues/68)) ([034df91](https://github.com/hyperi-io/culvert/commit/034df91604e6d04797dff1308a0aff136d572258))

## [2.1.17](https://github.com/hyperi-io/culvert/compare/v2.1.16...v2.1.17) (2026-10-06)

### Bug Fixes

* declare least-privilege CI token permissions ([#53](https://github.com/hyperi-io/culvert/issues/53)) ([6a4bea3](https://github.com/hyperi-io/culvert/commit/6a4bea32a9503675272ed26e55f7c71d04d16363))
* **deps:** update dependencies for GA ([#63](https://github.com/hyperi-io/culvert/issues/63)) ([792088c](https://github.com/hyperi-io/culvert/commit/792088c909ddbec2f7dd71f0242dd33f67075009))
* honour CULVERT_CRL_DAYS and keep crl.pem 0644 ([#59](https://github.com/hyperi-io/culvert/issues/59)) ([d8fd86e](https://github.com/hyperi-io/culvert/commit/d8fd86ef7612a480730416ba5854a1fa931fb35b))
* install urllib3 2.8.0 in the image for GHSA-8988-9cw3-xx77 and GHSA-vxq7-64xx-v4gw ([#55](https://github.com/hyperi-io/culvert/issues/55)) ([151443e](https://github.com/hyperi-io/culvert/commit/151443ea0c9d140af27a97757af2aef968ebf32d))
* move openvpn-auth-oauth2 to 2.2.0 ([#54](https://github.com/hyperi-io/culvert/issues/54)) ([5ddfc28](https://github.com/hyperi-io/culvert/commit/5ddfc285b83696531f1c31c6f1b8e96716628904))
* regenerate the Helm chart when the release stamps VERSION ([#56](https://github.com/hyperi-io/culvert/issues/56)) ([a993680](https://github.com/hyperi-io/culvert/commit/a9936806bd326d0a89eb5a9b64f294a1c402e74d))
* replace our resolver and domain in test fixtures ([#51](https://github.com/hyperi-io/culvert/issues/51)) ([88960f8](https://github.com/hyperi-io/culvert/commit/88960f83625650c1e957b2b8b8cb3d01273ff9b4))
* run vulture and coverage on scripts/ now hyperi-ci finds it ([#57](https://github.com/hyperi-io/culvert/issues/57)) ([18198b3](https://github.com/hyperi-io/culvert/commit/18198b3f95922da77681260fde6c64ae9749303d))
* set up scalo's logger in every culvert entry point ([#60](https://github.com/hyperi-io/culvert/issues/60)) ([5709ca0](https://github.com/hyperi-io/culvert/commit/5709ca0829286bca3dc836d19ef430b6722a731c))
* stamp the real version into the image and bound CULVERT_CRL_DAYS ([#61](https://github.com/hyperi-io/culvert/issues/61)) ([d5aa744](https://github.com/hyperi-io/culvert/commit/d5aa744e6c17471ffd32fb1299f3678a96ae3cbd))
* test hygiene and one CRL regeneration path ([#58](https://github.com/hyperi-io/culvert/issues/58)) ([91ad85e](https://github.com/hyperi-io/culvert/commit/91ad85e8c123585c5f2d2e83d847cca365f9fb60))

## [2.1.16](https://github.com/hyperi-io/culvert/compare/v2.1.15...v2.1.16) (2026-09-23)

### Bug Fixes

* **docs:** add a README Context section and the architecture doc ([#42](https://github.com/hyperi-io/culvert/issues/42)) ([94ec5e1](https://github.com/hyperi-io/culvert/commit/94ec5e1daeaf1f3609a4a31d9b481276ffa6070e)), closes [#38](https://github.com/hyperi-io/culvert/issues/38)
* raise the Python floor to 3.14 ([f71ee60](https://github.com/hyperi-io/culvert/commit/f71ee60ba628fdfcc840d8868f20aaeb5c074d03))

## [2.1.15](https://github.com/hyperi-io/culvert/compare/v2.1.14...v2.1.15) (2026-09-09)

### Bug Fixes

* **client:** separate the address clients dial from the certificate identity ([#37](https://github.com/hyperi-io/culvert/issues/37)) ([0a66586](https://github.com/hyperi-io/culvert/commit/0a66586b201e0760c55ebb065023838866c95523))

## [2.1.14](https://github.com/hyperi-io/culvert/compare/v2.1.13...v2.1.14) (2026-08-31)

### Bug Fixes

* catch the Helm chart drifting behind the latest release ([#28](https://github.com/hyperi-io/culvert/issues/28)) ([06af405](https://github.com/hyperi-io/culvert/commit/06af4055101ca6fd6c66fcade4de7ecb206e6408))
* **network:** clamp forwarded TCP MSS to the tunnel MTU ([#32](https://github.com/hyperi-io/culvert/issues/32)) ([9e1bfa0](https://github.com/hyperi-io/culvert/commit/9e1bfa03b8779be8b969ee6f7be5d706bcd705fc))

## [2.1.12](https://github.com/hyperi-io/culvert/compare/v2.1.11...v2.1.12) (2026-08-06)

## [2.1.11](https://github.com/hyperi-io/culvert/compare/v2.1.10...v2.1.11) (2026-08-03)

## [2.1.10](https://github.com/hyperi-io/culvert/compare/v2.1.9...v2.1.10) (2026-08-03)

## [2.1.9](https://github.com/hyperi-io/culvert/compare/v2.1.8...v2.1.9) (2026-08-03)

## [2.1.8](https://github.com/hyperi-io/culvert/compare/v2.1.7...v2.1.8) (2026-08-03)

## [2.1.7](https://github.com/hyperi-io/culvert/compare/v2.1.6...v2.1.7) (2026-08-03)

## [2.1.6](https://github.com/hyperi-io/culvert/compare/v2.1.5...v2.1.6) (2026-08-03)

## [2.1.5](https://github.com/hyperi-io/culvert/compare/v2.1.4...v2.1.5) (2026-08-02)

# Changelog

Notable changes, by release. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/).

Per-commit release notes are generated from the conventional-commit history and
published on the [GitHub releases page](https://github.com/hyperi-io/culvert/releases).
This file is the human summary of what changed and why it matters; it is not a
second copy of that log.

## [Unreleased]

### Changed

- Renamed from `hyperi-vpn` to `culvert`, relicensed BUSL-1.1 -> Apache-2.0, and
  published as a general-consumption container image
- Runs on [scalo](https://pypi.org/project/scalo/) (Apache-2.0) for its config
  cascade, logging, observability server and deployment contract
- **Probe surface is now `/livez`, `/readyz` and `/metrics` only.** `/healthz`
  and every `/health/*` alias were retired upstream and return 404. Update any
  probe, monitor or chart that referenced the old names
- WireGuard-over-HTTPS configuration renamed from `CULVERT_WG_DPI_BYPASS_*` to
  `CULVERT_WG_HTTPS_TUNNEL_*`, and the generated client files from
  `*-wg-dpi-*.conf` to `*-wg-https-*.conf`
- Product described as a VPN that travels over HTTPS rather than specifically as
  DPI bypass - censorship circumvention is one use of that, not the definition

### Fixed

- The Helm chart could not start OpenVPN: it granted only `NET_ADMIN`, and
  OpenVPN's privilege drop to `user nobody` also needs `SETUID`, `SETGID` and
  `SETPCAP`
- Kubernetes pods forwarded no client traffic, because `/proc/sys` is read-only
  in a container and nothing could enable `net.ipv4.ip_forward`. A privileged
  init container now does, on any cluster
- The server pushed `block-outside-dns` to every client. It is Windows-only, and
  an OpenVPN 2.7 client rejects the whole pushed option set over it, so no
  current Linux or macOS client could establish a full tunnel
- External PKI rejected certificates written by Easy-RSA or `openssl x509`,
  because the PEM check required the file to begin with the BEGIN line
- Issuing a WireGuard client did not add the peer to the running server, so the
  new client could not connect until the container was restarted
- WireGuard client traffic was never masqueraded, so it left the server with its
  tunnel source address and went nowhere
- `values-edge-fleet.yaml` shipped an unrestricted LoadBalancer, publishing the
  unauthenticated observability port, and could not render at all

### Added

- `pkiSecret` in the Helm chart mounts external PKI material from a Secret,
  which makes the documented file-based external-PKI path usable on Kubernetes
- `CULVERT_SECRETS_TC_KEY_PATH` shares the tls-crypt-v2 server key, which is
  what allows more than one replica to serve the same clients. The chart refuses
  a multi-replica install without it rather than failing at random in production
- `service.loadBalancerIP`, `sessionAffinity` and `externalTrafficPolicy` in the
  chart, with all four LoadBalancer knobs documented in `values.yaml`

## [2.1.0] - 2026-07-22

### Added

- Initial public release of `culvert`
- Default server is OpenVPN UDP-only; TCP, HTTPS/stunnel, WireGuard, and
  the WireGuard bypass are opt-in. Every listener uses a distinct subnet,
  so any combination can run together without collision (validated)
- `CULVERT_PROFILE` environment variable loads site-specific
  YAML profiles
- Shipped `profiles/example.yaml` as a reference site profile template
- `CULVERT_ORG_NAME` configuration field drives generic CA naming
  (`<org> VPN CA`); explicit `ca_cn` still wins
- Config validation: `CULVERT_STUNNEL_CERT` and `_STUNNEL_KEY`
  required when the HTTPS listener is enabled
- OSS metadata: `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`,
  `NOTICE`, GitHub issue and PR templates

### Changed

- All configuration uses the `CULVERT_*` environment prefix
- Default `ca_cn` now derives from `org_name` (empty -> `"VPN CA"`)
- Default `server_cn` no longer set - must be explicitly configured
- Default `stunnel_cert` / `stunnel_key` no longer set - must be
  explicitly configured when the HTTPS listener is enabled
- OIDC log strings genericised: `"Entra ID"` -> `"OIDC"`
- Client config headers and OAuth2 login page branded `"Culvert"`
- Dockerfile pulls `openvpn-auth-oauth2` and `wstunnel` directly from
  upstream GitHub releases
- Dockerfile labels for public release (GHCR source, Apache-2.0 licence)
- Python runtime library pinned to a compatible major range

### Removed

- Internal build args, registry fallbacks, and CI steps
- Generated `config/*.conf` artefacts (now gitignored)
- Internal hostnames, subnets, and infrastructure references from docs
  and examples

### Notes

- Releases follow SemVer and publish to GHCR as multi-arch images
