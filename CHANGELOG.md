# Changelog

## [0.71.0](https://github.com/kexa-io/kxn/compare/v0.70.0...v0.71.0) (2026-12-20)


### Features

* **telemetry:** on by default, sent to PostHog, off from kxn.toml ([#336](https://github.com/kexa-io/kxn/issues/336)) ([000cc4a](https://github.com/kexa-io/kxn/commit/000cc4a9465bb5f775df19b3e802ac5e21f94511))

## [0.70.0](https://github.com/kexa-io/kxn/compare/v0.69.0...v0.70.0) (2026-12-16)


### Features

* **github:** collect container images from repositories, detect CVE-2026-119618 ([#237](https://github.com/kexa-io/kxn/issues/237)) ([6fdc731](https://github.com/kexa-io/kxn/commit/6fdc7314888ed06881a83bf5775a4feadf81a228))


### Bug Fixes

* **github:** read rulesets, security settings and open alerts correctly ([#322](https://github.com/kexa-io/kxn/issues/322)) ([8209e7a](https://github.com/kexa-io/kxn/commit/8209e7a04e7ce6e71b44b3393c7ef6063d1dd596))
* **rules:** detect HTTP/2 for CVE-2026-119618 from the Upgrade header ([#236](https://github.com/kexa-io/kxn/issues/236)) ([0e2464f](https://github.com/kexa-io/kxn/commit/0e2464f4c911f69b3870179e2a4d2463b678e74e))
* **update:** keep rules in the user's cache under sudo, verify the binary ([#333](https://github.com/kexa-io/kxn/issues/333)) ([6cc1182](https://github.com/kexa-io/kxn/commit/6cc118210939c8ea700b16b4220273056b5444d7))

## [0.69.0](https://github.com/kexa-io/kxn/compare/v0.68.0...v0.69.0) (2026-12-14)


### Features

* **audit:** one compliance report across every target, audit guide ([#328](https://github.com/kexa-io/kxn/issues/328)) ([0e06000](https://github.com/kexa-io/kxn/commit/0e06000e64e50da8f5597b43e746f9e8a5e9faf9))

## [0.68.0](https://github.com/kexa-io/kxn/compare/v0.67.0...v0.68.0) (2026-12-14)


### Features

* **aws:** AWS depth, ISO 27001 and attack paths ([#317](https://github.com/kexa-io/kxn/issues/317)) ([e0b8bc6](https://github.com/kexa-io/kxn/commit/e0b8bc637732ef0abdeb18b632b2601ae4e4d124))
* **compliance:** SOC 2 availability, finer access criteria, Proxmox security pack ([#325](https://github.com/kexa-io/kxn/issues/325)) ([5f74f00](https://github.com/kexa-io/kxn/commit/5f74f0004722c688c36c111730edb734068a7c16))
* **pulumi:** scan Pulumi programs before deployment ([#318](https://github.com/kexa-io/kxn/issues/318)) ([ab2b345](https://github.com/kexa-io/kxn/commit/ab2b345b95fa931e65499c82b1741364396eb40d))
* **telemetry:** opt-in anonymous usage statistics ([#319](https://github.com/kexa-io/kxn/issues/319)) ([ee2feed](https://github.com/kexa-io/kxn/commit/ee2feed5bc70de9fde6a5f84ba6e86d91b5b7991))


### Bug Fixes

* **deps:** lettre 0.11.26, p521 0.14.1 (RUSTSEC-2026-0662, -0665 to -0669) ([#329](https://github.com/kexa-io/kxn/issues/329)) ([6620f1a](https://github.com/kexa-io/kxn/commit/6620f1a3c02461a39cd3fb08e111b1032d2a34a9))
* **save:** make the streaming, search and cloud backends work against real servers ([#316](https://github.com/kexa-io/kxn/issues/316)) ([25f4776](https://github.com/kexa-io/kxn/commit/25f4776b7143edc1642d5c277b57459ace3d413d))
* **telemetry:** name the paths command so develop builds again ([#320](https://github.com/kexa-io/kxn/issues/320)) ([8ad73c1](https://github.com/kexa-io/kxn/commit/8ad73c13c5b42cd4a90668c0fd22e1e2cc099a35))

## [0.67.0](https://github.com/kexa-io/kxn/compare/v0.66.0...v0.67.0) (2026-11-27)


### Features

* **compliance:** NIS2, SOC 2 and GDPR on every platform, --framework report ([#313](https://github.com/kexa-io/kxn/issues/313)) ([1cd6363](https://github.com/kexa-io/kxn/commit/1cd636342823b35f424b08f07b7be246fb5f9e3d))


### Bug Fixes

* **save:** never quote a URI password in save backend errors ([#312](https://github.com/kexa-io/kxn/issues/312)) ([7f00553](https://github.com/kexa-io/kxn/commit/7f00553c61538eb23f6f6769d203ba9a500bba6f))

## [0.66.0](https://github.com/kexa-io/kxn/compare/v0.65.0...v0.66.0) (2026-11-27)


### Features

* **save:** logs to MySQL and MongoDB, new Cassandra and SQL Server backends ([#309](https://github.com/kexa-io/kxn/issues/309)) ([af3e03b](https://github.com/kexa-io/kxn/commit/af3e03b6e1ff6d27ca4fb0f3ae1af301b9218806))

## [0.65.0](https://github.com/kexa-io/kxn/compare/v0.64.0...v0.65.0) (2026-11-24)


### Features

* **save:** store each cycle's pass/fail counts; dashboards read the last cycle per target ([#300](https://github.com/kexa-io/kxn/issues/300)) ([ee901e1](https://github.com/kexa-io/kxn/commit/ee901e11d9e3407f1d7d389d73d443b90cc44653))


### Bug Fixes

* **cli:** "1 file" instead of "1 files" in scan and rules output ([#302](https://github.com/kexa-io/kxn/issues/302)) ([9946eca](https://github.com/kexa-io/kxn/commit/9946eca77643441b9c42520a316f2e7dbf33387c))
* **config:** report unknown kxn.toml keys instead of ignoring them ([#292](https://github.com/kexa-io/kxn/issues/292)) ([d89a927](https://github.com/kexa-io/kxn/commit/d89a927966eb2b1719902a749591f782121b8298))
* **cve:** keep open CVEs on installed packages ([#295](https://github.com/kexa-io/kxn/issues/295)) ([2a964f1](https://github.com/kexa-io/kxn/commit/2a964f1472aab27e161264473221ea1334f3aac2))
* kxn-stack dashboards never imported, Ubuntu CVE tracker empty, and five more ([#297](https://github.com/kexa-io/kxn/issues/297)) ([6a49dda](https://github.com/kexa-io/kxn/commit/6a49dda4dcea4b874cd5934df1bc06e57e4c73c2))
* **release:** bump only the marked appVersion line of the Helm charts ([#305](https://github.com/kexa-io/kxn/issues/305)) ([e7dc66c](https://github.com/kexa-io/kxn/commit/e7dc66ce4e9686226c96b664c27f7c1be468e8d8))
* **remediate:** fail on commands that exit non-zero and on failed fixes ([#293](https://github.com/kexa-io/kxn/issues/293)) ([70374d9](https://github.com/kexa-io/kxn/commit/70374d9a8ccebc50be93a5b42c0f32fa258c3ab9))
* secrets in logs, Twilio sender, provider aliases and six more audit findings ([#296](https://github.com/kexa-io/kxn/issues/296)) ([de898f8](https://github.com/kexa-io/kxn/commit/de898f83be4a023ef55f481b7981284fd308f2cb))
* **webhook:** send /event violations to the --save and --alert channels ([#294](https://github.com/kexa-io/kxn/issues/294)) ([ce33a7c](https://github.com/kexa-io/kxn/commit/ce33a7c10cd44a726f2966ccc02d2e3021dd4ad7))

## [0.64.0](https://github.com/kexa-io/kxn/compare/v0.63.0...v0.64.0) (2026-11-23)


### Features

* **cassandra:** native Cassandra provider, CIS Cassandra 5.0 v1.1.0 and monitoring ([#288](https://github.com/kexa-io/kxn/issues/288)) ([b2c1f8c](https://github.com/kexa-io/kxn/commit/b2c1f8c09b208aae2ec3fb453536f4c8085164cb))
* **db:** CIS MongoDB, Oracle, MySQL and PostgreSQL rebuilt on current benchmarks; kxn logs reads databases ([#287](https://github.com/kexa-io/kxn/issues/287)) ([8ad4cad](https://github.com/kexa-io/kxn/commit/8ad4cadd537ce90f53cb5a731946c9246574d31b))
* **init:** register the MCP server with 21 AI agents ([#286](https://github.com/kexa-io/kxn/issues/286)) ([ef9b9ed](https://github.com/kexa-io/kxn/commit/ef9b9ed5200bf7cf7af88d52a582ee3120dbd4ba))


### Bug Fixes

* **secrets:** split AWS and Vault token references on the last slash ([#289](https://github.com/kexa-io/kxn/issues/289)) ([34431a7](https://github.com/kexa-io/kxn/commit/34431a74786f8ce00dcf7d2a29f98877402738b6))

## [0.63.0](https://github.com/kexa-io/kxn/compare/v0.62.0...v0.63.0) (2026-11-22)


### ⚠ BREAKING CHANGES

* **googleworkspace:** the previous google-workspace-cis pack (gw-cis-* rules, Terraform provider) is replaced; none of its rules was ever evaluated, the objects it read were never produced. compliance-mapping.toml is remapped.
* **m365:** rules/entra-id-cis.toml and rules/o365-cis.toml are removed. They targeted Terraform data sources that never produced the objects they read, so none of their rules was ever evaluated; rules/m365-cis.toml replaces both. compliance-mapping.toml is remapped.
* **azure:** rules/azure-iam-cis.toml is removed (its RBAC checks are CIS 5.3.3, 5.4 and 5.7 or in the new azure-best-practices.toml; its Entra checks are covered by entra-id-cis and azure-sp-expiry). Old azure-cis controls that are not in v6.0.0 move to azure-best-practices.toml, and Azure rule names change accordingly.
* **gcp:** rules/gcp-iam-cis.toml is removed; its CIS rules moved into gcp-cis.toml under their v3.0.0 numbers, the others into the new gcp-best-practices.toml. GKE rules move to gcp-gke.toml. GCP rule names changed accordingly.

### Features

* **azure:** CIS Azure Foundations v6.0.0, every Resource Graph type as an object ([#279](https://github.com/kexa-io/kxn/issues/279)) ([78a4286](https://github.com/kexa-io/kxn/commit/78a4286c77e71a96668bcc9feb6c624978a687f9))
* **gcp:** CIS GCP Foundations v3.0.0 in full, every Cloud Asset type as an object ([#278](https://github.com/kexa-io/kxn/issues/278)) ([e085c93](https://github.com/kexa-io/kxn/commit/e085c9364811ca9d0d351276ea857d5610a97a70))
* **gcp:** every GCP rule evaluated on gcp://, full inventory through Cloud Asset ([b9fe05f](https://github.com/kexa-io/kxn/commit/b9fe05fbdff9a07ab0a0b7c51191b1b145f039ce))
* **gcp:** every GCP rule evaluated on gcp://, full inventory through Cloud Asset ([78969fc](https://github.com/kexa-io/kxn/commit/78969fcdfee2777386fdf37acede55e658852630))
* **googleworkspace:** CIS Google Workspace v1.4.0 through the Cloud Identity Policy API ([#281](https://github.com/kexa-io/kxn/issues/281)) ([9eecd0d](https://github.com/kexa-io/kxn/commit/9eecd0dd820d36964cdc56a7499bf518f210ecf3))
* **m365,googleworkspace:** CISA SCuBA baselines and Intune devices ([#282](https://github.com/kexa-io/kxn/issues/282)) ([07bf3b8](https://github.com/kexa-io/kxn/commit/07bf3b824839126ae296aad5fea9a242179a4972))
* **m365:** CIS Microsoft 365 Foundations v7.0.0 on a native m365 provider ([#280](https://github.com/kexa-io/kxn/issues/280)) ([f666373](https://github.com/kexa-io/kxn/commit/f666373ce4717e41fe49cddcfb52d0d7e9235180))

## [0.62.0](https://github.com/kexa-io/kxn/compare/v0.61.0...v0.62.0) (2026-11-21)


### Features

* **gitlab:** gitlab:// provider and security rules ([#272](https://github.com/kexa-io/kxn/issues/272)) ([99301b8](https://github.com/kexa-io/kxn/commit/99301b8685007704dbde36ef6181e2dcda561dfb))
* **k8s,docker:** container_images — the image and version every container runs ([#271](https://github.com/kexa-io/kxn/issues/271)) ([91cfe93](https://github.com/kexa-io/kxn/commit/91cfe936e8268de85203f0e37175549fd585b1c6))
* **ssh:** network devices — routers, switches, firewalls ([#269](https://github.com/kexa-io/kxn/issues/269)) ([cb4b10f](https://github.com/kexa-io/kxn/commit/cb4b10f727ea0630dcc934d14cc69b70e10ff457))
* **ssh:** Windows hosts over the built-in OpenSSH server ([#273](https://github.com/kexa-io/kxn/issues/273)) ([bf25c02](https://github.com/kexa-io/kxn/commit/bf25c02e4df6dee8eaca1f018f5f693a98028202))


### Bug Fixes

* **rules:** secrets-rotation packs judged compliance backwards ([#274](https://github.com/kexa-io/kxn/issues/274)) ([50aee60](https://github.com/kexa-io/kxn/commit/50aee609ee7d25fd6d9b1741b484ad9d9f5cf858))

## [0.61.0](https://github.com/kexa-io/kxn/compare/v0.60.0...v0.61.0) (2026-11-20)


### Features

* **cli:** jsonl output for kxn get and kxn top ([#265](https://github.com/kexa-io/kxn/issues/265)) ([3061cee](https://github.com/kexa-io/kxn/commit/3061cee307e8d3eb95823fd7195d69f37efa3980))
* **cli:** one-line errors when a target among several fails ([ca508ce](https://github.com/kexa-io/kxn/commit/ca508cef5fef3808e9df1e2d9253fd0366351a3c))
* **gcp:** gcp:// with no project covers every project ([402694d](https://github.com/kexa-io/kxn/commit/402694d2781ff9d0626c22023673db97918c6082))
* **gcp:** gcp:// with no project covers every project; rules sync moves to kxn-rules ([bdd5cd3](https://github.com/kexa-io/kxn/commit/bdd5cd3975f3ba3c94b346c1f2d4ed7b109c4332))

## [0.60.0](https://github.com/kexa-io/kxn/compare/v0.59.0...v0.60.0) (2026-11-19)


### Features

* **get:** describe many more cloud objects ([2eea991](https://github.com/kexa-io/kxn/commit/2eea991fb916cf36b40f125f820675bbcd3be4fa))
* **get:** describe many more cloud objects ([8de11c0](https://github.com/kexa-io/kxn/commit/8de11c042bd7454a60519161d304a83b237cd102))

## [0.59.0](https://github.com/kexa-io/kxn/compare/v0.58.0...v0.59.0) (2026-11-19)


### Features

* **cli:** kxn get and kxn top — objects and metrics of any target, fast ([4dc40a7](https://github.com/kexa-io/kxn/commit/4dc40a756362bfe80acd6e7aed4f4d309c7c13c5))
* **cli:** kxn get and kxn top — objects and metrics of any target, fast ([de3a4bb](https://github.com/kexa-io/kxn/commit/de3a4bbc2eed4bb26bd78d3624c74b36dab86c2e))
* **cli:** make the outdated-version warning stand out ([682657b](https://github.com/kexa-io/kxn/commit/682657bc4f9132fe2ba0f857754a69e43a162143))
* **cli:** tell interactive users when a newer release exists ([96032de](https://github.com/kexa-io/kxn/commit/96032dec07dad8a1b7e2502f80b8eae36fcef992))
* **cli:** tell interactive users when a newer release exists ([57ce82f](https://github.com/kexa-io/kxn/commit/57ce82fa8314253c197fac6f3967df0d527efc07))
* github://, docker://, forgejo:// and googleworkspace:// targets ([a46d96c](https://github.com/kexa-io/kxn/commit/a46d96ca2a0b3fd2927bdeeb688395d34f78ad2d))
* github://, docker://, forgejo:// and googleworkspace:// targets ([47f01d6](https://github.com/kexa-io/kxn/commit/47f01d6ec59adb708d920ac3332098332fd5697d))
* **install:** KXN_VERSION=dev installs the newest pre-release ([9874314](https://github.com/kexa-io/kxn/commit/98743144c90c08fdc5404f39c9874053893cc13e))
* **install:** KXN_VERSION=dev installs the newest pre-release ([48f705e](https://github.com/kexa-io/kxn/commit/48f705e4a1ca50872314b96d6d1ca0796fb559b7))
* **logs:** read a pod's logs — kxn logs k8s://&lt;context&gt;/&lt;namespace&gt;/&lt;pod&gt; ([99e5b26](https://github.com/kexa-io/kxn/commit/99e5b26e89a5c4a30601bd26cf5b1b5c3f09b1de))
* **logs:** read a pod's logs — kxn logs k8s://&lt;context&gt;/&lt;namespace&gt;/&lt;pod&gt; ([3c29d99](https://github.com/kexa-io/kxn/commit/3c29d99c7e455d65debbb3ed63e44d6226cfce8b))
* **top:** metrics for GCP, AWS, Azure and HTTP targets ([fefdc24](https://github.com/kexa-io/kxn/commit/fefdc24efa4b278afcdd646f724d89d0a98ce8e8))
* **top:** metrics for GCP, AWS, Azure and HTTP targets ([e3902bc](https://github.com/kexa-io/kxn/commit/e3902bce50e412ce113a9e43275ac4a3dc4dd547))


### Bug Fixes

* **release:** kxn --version reports the release tag, pre-releases included ([2d0fc38](https://github.com/kexa-io/kxn/commit/2d0fc384d308e36a6bc1fc0a44bf3cf9e5107a4c))
* **release:** kxn --version reports the release tag, pre-releases included ([f2804a6](https://github.com/kexa-io/kxn/commit/f2804a6bbb955cdab03a537b3fedd98e708a717c))

## [0.58.0](https://github.com/kexa-io/kxn/compare/v0.57.1...v0.58.0) (2026-11-19)


### Features

* **kubernetes:** read the kubeconfig — `kxn k8s://<context>` ([76b6384](https://github.com/kexa-io/kxn/commit/76b6384bebdfbd6a3a0daff7771f4a1154c086b0))
* **kubernetes:** read the kubeconfig — kxn k8s://&lt;context&gt; ([f3f67f2](https://github.com/kexa-io/kxn/commit/f3f67f2b6da4984b3ae2ed6a6a87fe4c1fdb9092))
* **rules:** configurable rules source, downloaded once and kept fresh ([99fdefa](https://github.com/kexa-io/kxn/commit/99fdefadcd6ba740eafb189b248f4d4183a5f0ae))
* **rules:** configurable rules source, downloaded once and kept fresh ([e631602](https://github.com/kexa-io/kxn/commit/e6316021d5ccf83bc14826576793566c37732208))


### Bug Fixes

* **cli:** make the documented commands work ([d81c13f](https://github.com/kexa-io/kxn/commit/d81c13f7965b8eacb7762a878db1d0d3133d0cb5))
* **deps:** enable TLS for MySQL and patch RUSTSEC advisories ([3950bed](https://github.com/kexa-io/kxn/commit/3950bed3704476ce61ebe5af8aa3f62478e9fc63))
* **helm:** repair kxn-logs and align the charts on v0.57.1 ([5065849](https://github.com/kexa-io/kxn/commit/50658491d93f0083a8abf41934177daf8ddd26f7))
* **install:** a public one-line installer, first thing in the README ([af250a3](https://github.com/kexa-io/kxn/commit/af250a362beb3cebb275c4de510ce6d470a6c328))
* make the first `kxn https://...` run credible ([6e22dda](https://github.com/kexa-io/kxn/commit/6e22ddacb6ce0d2e673642e3f5ba0f788bb0aefd))
* **release:** build Linux binaries in Debian 12 ([5761ae1](https://github.com/kexa-io/kxn/commit/5761ae172ecc45ff99a81bdf22aca1096de35a87))
* **release:** build Linux binaries in Debian 12 ([bda4093](https://github.com/kexa-io/kxn/commit/bda40936432bf6014cfe24aa273194dafe03f378))
* **release:** build the linux x86_64 binary with cross ([50d0622](https://github.com/kexa-io/kxn/commit/50d0622457b992b1c3842a65629dbeacb67445fb))
* **rules:** remove false positives on healthy targets ([4008eb4](https://github.com/kexa-io/kxn/commit/4008eb45c6bb0295f8ca2096aaaba040aa800c7e))
* **save:** index the foreign keys walked by the postgres retention purge ([0e6deb5](https://github.com/kexa-io/kxn/commit/0e6deb53b2ceea81dd4f5d4abc0b856a526508e1))
* **save:** index the foreign keys walked by the postgres retention purge ([276cb9c](https://github.com/kexa-io/kxn/commit/276cb9c46c45c17c71de95101d191f9012b3fc7c))
* **save:** ne plus rejouer le DDL postgres à chaque sauvegarde ([a80608b](https://github.com/kexa-io/kxn/commit/a80608b890c3123c6c73f2d1f0af7742b7e6a27d))
* **save:** ne plus rejouer le DDL postgres à chaque sauvegarde (deadlocks, scans perdus) ([7e575e6](https://github.com/kexa-io/kxn/commit/7e575e62d6bf7dcd8ffef46a9a2bd870cae1cc50))
* **secrets:** reach real Vault/OpenBao KV paths and AWS secret names ([d90fece](https://github.com/kexa-io/kxn/commit/d90fecefb78e261f5b6f9853991917bae5ae6ef9))
* **secrets:** reach real Vault/OpenBao KV paths and AWS secret names ([3092c83](https://github.com/kexa-io/kxn/commit/3092c83183c82211ba4e8f0ba0a069f49ad5f662))
* **ssh:** stop reporting violations kxn could not observe ([9981880](https://github.com/kexa-io/kxn/commit/9981880044e7fa7eb31b8b12bfeb3ec06a7f1d5e))
* **ssh:** stop reporting violations kxn could not observe ([345ffc4](https://github.com/kexa-io/kxn/commit/345ffc4271dfd620868f48cca2da02dbf2644b1d))
* **watch:** stop leaving holes in metric time series ([26dcbc4](https://github.com/kexa-io/kxn/commit/26dcbc424b2cd9d540d89d1065604dc708b398dd))

## [0.57.1](https://github.com/kexa-io/kxn/compare/v0.57.0...v0.57.1) (2026-11-13)


### Bug Fixes

* **cli:** exemple de configuration du service dans le crate (build Docker) ([f51a14d](https://github.com/kexa-io/kxn/commit/f51a14d429f8dd815cc5a60a307ad6eeefa41b02))
* **cli:** exemple de configuration du service dans le crate (build Docker) ([ea3f800](https://github.com/kexa-io/kxn/commit/ea3f800f673aadad6342e730fb2841176442a31e))

## [0.57.0](https://github.com/kexa-io/kxn/compare/v0.56.0...v0.57.0) (2026-11-13)


### Features

* **cli:** kxn watch install / uninstall (service systemd) ([2c1b557](https://github.com/kexa-io/kxn/commit/2c1b55704df88ca900ec1698ee14b5d7ee8e4fdb))
* **cli:** kxn watch install / uninstall pour le service systemd ([43e892f](https://github.com/kexa-io/kxn/commit/43e892f3f18cdabdbd699c2b6b72b28ef7687799))


### Bug Fixes

* **cli:** kxn watch install compile sous Windows ([56ab04f](https://github.com/kexa-io/kxn/commit/56ab04f3a63e0a5e861c04d972fe6fabc7853750))
* **cli:** kxn watch install compile sous Windows ([eadf871](https://github.com/kexa-io/kxn/commit/eadf87148c0a734e2db4ac697b1d29e6e2ec8535))

## [0.56.0](https://github.com/kexa-io/kxn/compare/v0.55.2...v0.56.0) (2026-11-12)


### Features

* **alerts:** route alerts by severity from [alerts]; resolve secrets everywhere ([a2df235](https://github.com/kexa-io/kxn/commit/a2df2356678579aa1e7375c50ab40933bb5f52cc))
* **rules:** detect CVE-2026-119618 in Apache httpd, add NOT_REGEX condition ([d3886b8](https://github.com/kexa-io/kxn/commit/d3886b80b8185508ccc5604406f3d79c2129a31d))
* **rules:** detect CVE-2026-119618 in Apache httpd, add NOT_REGEX condition ([177b581](https://github.com/kexa-io/kxn/commit/177b5813a9dc36fa219fe86d000629c3ee6d61e1))


### Bug Fixes

* **providers/k8s:** alert on containers restarting now, not on lifetime restarts ([dc8c13e](https://github.com/kexa-io/kxn/commit/dc8c13e8a099129c7aeeba5af46456949308ab82))

## [0.55.2](https://github.com/kexa-io/kxn/compare/v0.55.1...v0.55.2) (2026-11-12)


### Bug Fixes

* **deps:** bump openssl to 0.10.82 and rustix to 1.1.6 for RustSec advisories ([da39c72](https://github.com/kexa-io/kxn/commit/da39c72675a66084637aa06188e9d1e1a9439044))
* **deps:** bump openssl to 0.10.82 and rustix to 1.1.6 for RustSec advisories ([623d9ce](https://github.com/kexa-io/kxn/commit/623d9ce0ca1b1636ba2ea94b678c46cce6ec6d2a))
* **logs:** back off when a log follow closes without output, drop kubelet follow errors ([6e69da7](https://github.com/kexa-io/kxn/commit/6e69da7a7b46609155e996bfeab70d050c8dc4c8))
* **logs:** back off when a log follow closes without output, drop kubelet follow errors ([ab18f9e](https://github.com/kexa-io/kxn/commit/ab18f9ef07258df882fd58ff8ea697c8123037dd))

## [0.55.1](https://github.com/kexa-io/kxn/compare/v0.55.0...v0.55.1) (2026-11-09)


### Bug Fixes

* **deps:** bump rusqlite to 0.41 for patched libsqlite3-sys (RUSTSEC-2026-0459) ([6a7d6bf](https://github.com/kexa-io/kxn/commit/6a7d6bfb480180ca0451962386409615ba19bea6))
* **deps:** bump rusqlite to 0.41 for patched libsqlite3-sys (RUSTSEC-2026-0459) ([e478ca6](https://github.com/kexa-io/kxn/commit/e478ca6d97f5ac4c086836993762249e1c039b03))
* **k8s:** read-only manifest runs end to end (numeric UID, metrics token, 0.55.0) ([7bb42c4](https://github.com/kexa-io/kxn/commit/7bb42c4552fe5380315a91032f2732bafe5e773d))
* **k8s:** read-only manifest runs end to end (numeric UID, metrics token, 0.55.0) ([952e2ae](https://github.com/kexa-io/kxn/commit/952e2ae187257b74b8415bb73a5972ef6d2c5421))

## [0.55.0](https://github.com/kexa-io/kxn/compare/v0.54.0...v0.55.0) (2026-11-08)


### Features

* **aws:** native collector and a single SigV4 signer — written, not validated ([f41c0d6](https://github.com/kexa-io/kxn/commit/f41c0d65658da68eafd88af3a55b19de3ba53b5e))
* **azure:** collect Defender plans, diagnostic settings, MySQL TLS and VM extensions ([f261bf3](https://github.com/kexa-io/kxn/commit/f261bf36321e198c359c4cbf4f2bd97d464b3736))
* **azure:** native ARM provider — one generic collector, no SDK ([978b709](https://github.com/kexa-io/kxn/commit/978b7092fd7ddd9c0b8f4a798d3d76a843c6263c))
* **db:** encrypt database connections, and mean it when asked to verify ([c8a2ad7](https://github.com/kexa-io/kxn/commit/c8a2ad79d12a153ed6433cb21119bd19a8b4bd24))
* **gcp:** collect GKE clusters and storage buckets natively ([2c42406](https://github.com/kexa-io/kxn/commit/2c4240641dd2a03609848f4f68b2a5b6a5d5fd35))
* **gcp:** collect the seven objects gcp-cis judges, compactly ([671c494](https://github.com/kexa-io/kxn/commit/671c49417db5a88d3456281f54a258ad2f00dd81))
* **helm:** native Helm provider — releases read from the cluster, not the CLI ([5978da1](https://github.com/kexa-io/kxn/commit/5978da154897056d1d5276de6c6bbf009199f409))
* **kubernetes:** client-certificate authentication, and credentials in the three forms a kubeconfig uses ([1b7ef8a](https://github.com/kexa-io/kxn/commit/1b7ef8aae8ce58d65d7ed1f99a4c73f096f1d7fa))
* **msgraph:** fall back to the Azure CLI, like the azure provider already does ([5ce35fc](https://github.com/kexa-io/kxn/commit/5ce35fc837cfbc0463537d3deb9ad9871025ff2a))
* **os:** collect what the OS rule packs have always asked for ([fa35bb8](https://github.com/kexa-io/kxn/commit/fa35bb848c7178c760215532b3341572eb19fc7e))
* **providers/k8s:** expose pod phase in pod_restarts rows ([d8c70cb](https://github.com/kexa-io/kxn/commit/d8c70cb94f3f8a9135999dc097a824bdf8311518))
* **providers/k8s:** expose pod phase in pod_restarts rows ([f53d537](https://github.com/kexa-io/kxn/commit/f53d537996ae6a9d6421655eca12c5e53ca5c933))
* **remediate:** --auto, the unattended mode the rotation guides document ([4dc3e36](https://github.com/kexa-io/kxn/commit/4dc3e36bb298943da29afffe0fdc23f5cbef6cf9))
* **rules:** kxn rules validate — catch rules no collector can ever feed ([e3ae6e8](https://github.com/kexa-io/kxn/commit/e3ae6e85c14eee673784c2c4914bf8737cf3c3e3))
* **save:** default postgres retention of 7 days for logs and metrics ([7f6ed89](https://github.com/kexa-io/kxn/commit/7f6ed89c52224d533fd458a91f5c9857b57fb3f2))
* **save:** default postgres retention of 7 days for logs and metrics ([44a40a6](https://github.com/kexa-io/kxn/commit/44a40a6fbb84ded42f01beb7130219bad9281935))


### Bug Fixes

* **aws:** one SigV4 implementation, and a save that reports what it did ([c4358e7](https://github.com/kexa-io/kxn/commit/c4358e73c0e5f710bb15baceed7e8844e0f7a313))
* **aws:** read the credentials the operator actually has, and stop repeating one finding ([ca23c57](https://github.com/kexa-io/kxn/commit/ca23c57cb9fb0b4ed58b717e47061486b4441d9f))
* **cli:** a scan that evaluated nothing must not report a clean run ([73daea2](https://github.com/kexa-io/kxn/commit/73daea2b5ce56b85f833a41fb18870af169c0899))
* **cli:** reach every target scheme the parser supports, and aim docker-cis ([6131c7d](https://github.com/kexa-io/kxn/commit/6131c7dfefb67913ab953060e5c821c6abf19e12))
* **docker,mongodb:** measure the host instead of assuming it ([70f718f](https://github.com/kexa-io/kxn/commit/70f718f86a9d714a02b590fee3ef157c98c5a01d))
* **docker:** ship the terraform profiles in the image ([bd5082f](https://github.com/kexa-io/kxn/commit/bd5082f76f92f9c75f7f279025c2615a4456ae76))
* **googleworkspace:** say which scopes are missing, and how to get them ([31dc445](https://github.com/kexa-io/kxn/commit/31dc44592099f3f554b9a727cbfde857a5be1c53))
* **http:** every client carries a timeout, and the invariant is pinned ([9fbe75f](https://github.com/kexa-io/kxn/commit/9fbe75f4ef8a74beb19a3cbd5d0b28cd82b081bb))
* **mysql,postgresql:** stop inventing findings on a database nobody misconfigured ([6cc5e4e](https://github.com/kexa-io/kxn/commit/6cc5e4ecc61f6082c49b47f581d066b28547fef4))
* **nginx:** state the absent security headers instead of relying on the fallback ([d6d95c6](https://github.com/kexa-io/kxn/commit/d6d95c659cad38278e6b73725b6f925764065f2f))
* **oracle:** two queries that never ran, and 335 findings about Oracle's own schemas ([303515f](https://github.com/kexa-io/kxn/commit/303515f95dca0f29ef8f66aae2607a85f31ab2fc))
* **postgresql:** a scanned server could redirect kxn's next connection ([a74505b](https://github.com/kexa-io/kxn/commit/a74505b11a1aba1fad2212206619f022f0f00203))
* **prometheus,grpc:** make the documented target forms actually reach the server ([308190c](https://github.com/kexa-io/kxn/commit/308190c20232f7e8f7f1e69cbe13812c45c17622))
* **rules:** a hashicorp/azurerm pack applies to an azure target ([b4eabf4](https://github.com/kexa-io/kxn/commit/b4eabf43506f14cfbf25c15fbd61a3cec6772397))
* **rules:** a null property is an empty collection, not a violation ([4b38eec](https://github.com/kexa-io/kxn/commit/4b38eec40b76a69b1c983208ddc8c57ed9b6eb10))
* **rules:** five more rules that demanded the problem they report ([5374791](https://github.com/kexa-io/kxn/commit/5374791f7797f1c22a7fa5874e9721c46de50d5e))
* **secrets:** stop publishing connection passwords to Slack, Jira and reports ([75f817b](https://github.com/kexa-io/kxn/commit/75f817b8b5f40438208ca84ca43724e8a1c5302c))
* **security:** close the rules supply chain, the remediation bypass and four reachable panics ([8e94f15](https://github.com/kexa-io/kxn/commit/8e94f155c30643753e25188828e3485f9a7f0e5a))
* **ssh,engine:** a flat dotted key was unreachable, and six rules read names nothing produced ([fa3ec59](https://github.com/kexa-io/kxn/commit/fa3ec59b7e9f2a9d54c09c2eae98f7ca57026136))
* **ssh:** the largest pack in the repository was unusable, 4475 violations of 4655 ([1c78169](https://github.com/kexa-io/kxn/commit/1c781695f6b11bdc19a0b5ba1b31905ff35c5a0f))
* **targets:** accept both documented target forms everywhere, not one per command ([674b6e9](https://github.com/kexa-io/kxn/commit/674b6e9efec4b838e42400608d482c3b53eab6a9))
* **vault:** drop the needless borrows the shared client made redundant ([14fc055](https://github.com/kexa-io/kxn/commit/14fc05515dc82f1f53a903596b205651991a1a3d))
* **wasm:** the summary test counted rules where the code counts verdicts ([48bfa4c](https://github.com/kexa-io/kxn/commit/48bfa4c5e90f5c2679e17026fd52910b1a7cb9ca))
* **watch:** honor -R, derive provider from uri, make [rules] optional ([1b2825f](https://github.com/kexa-io/kxn/commit/1b2825f000240b0c40c89cdcbdc3322c0d7de7d3))
* **watch:** honor -R, derive provider from uri, make [rules] optional ([d87de77](https://github.com/kexa-io/kxn/commit/d87de778b5609e187b11e89b58feadfb0701e420))
* **watch:** key alert dedup on resource identity, not its full payload ([58b7c4c](https://github.com/kexa-io/kxn/commit/58b7c4c9737078a1798787a731851de5d7e7b2ab))
* **watch:** key alert dedup on resource identity, not its full payload ([eb35c65](https://github.com/kexa-io/kxn/commit/eb35c65eb359f9ebc1778f6a86b1f590036b4016))
* **watch:** never apply a rule's remediation unless asked, and once per cycle ([e35438b](https://github.com/kexa-io/kxn/commit/e35438b3564ccabfdbca0237ba36bfbe2cd59ade))
* **watch:** run a rule's shell remediation on the target, not on the kxn host ([4be7537](https://github.com/kexa-io/kxn/commit/4be75378c658f985ab28786c9076a72e6380cabc))
* **watch:** the metrics endpoint answered everyone, and never read the request ([11955a1](https://github.com/kexa-io/kxn/commit/11955a144feacac79ddcbee76942b0fbb04af45f))
* **webhook:** close an unauthenticated path that handed the Azure token away ([dfbf6b7](https://github.com/kexa-io/kxn/commit/dfbf6b7d83d8d0ef3dc40cd8a1ab5af4169c9e13))


### Performance Improvements

* **scan:** collect what the rules read, not everything the provider offers ([70bb96c](https://github.com/kexa-io/kxn/commit/70bb96c4c1e89227975e7460bb39507b92b78f55))

## [0.54.0](https://github.com/kexa-io/kxn/compare/v0.53.0...v0.54.0) (2026-09-23)


### Features

* **recommend:** --patch-dir, --apply and --yes to turn recommendations into workload patches ([#191](https://github.com/kexa-io/kxn/issues/191)) ([dbee8e5](https://github.com/kexa-io/kxn/commit/dbee8e55401c46ffbffed0b2276d63ca87b34b83))
* **watch:** usage sampler — CPU/RAM every 1/5/10 s, flat pod_resource tables and 5m/1h tiers ([#190](https://github.com/kexa-io/kxn/issues/190)) ([fe4e25f](https://github.com/kexa-io/kxn/commit/fe4e25fb4cade9023b427e0342a2bfba27385585))


### Bug Fixes

* **watch:** never run a rule pack's remediation against a target of another provider ([#189](https://github.com/kexa-io/kxn/issues/189)) ([516aa02](https://github.com/kexa-io/kxn/commit/516aa0201ab0bebeb59625458cc65064562134b0))

## [0.53.0](https://github.com/kexa-io/kxn/compare/v0.52.3...v0.53.0) (2026-09-22)


### Features

* **cli:** kxn recommend — Kubernetes right-sizing report as text, JSON, TOON or PDF ([#186](https://github.com/kexa-io/kxn/issues/186)) ([00b200b](https://github.com/kexa-io/kxn/commit/00b200b7526dc500c5e95b03b5c467abd6b90e3e))
* **providers:** pod_efficiency probe, kubelet CPU/RAM fallback and Kubernetes resource rules ([#184](https://github.com/kexa-io/kxn/issues/184)) ([87e85c9](https://github.com/kexa-io/kxn/commit/87e85c958d3233e9bbfc2d5bffa357f912e032e2))
* **watch:** --metrics-resources exposes per-container and per-node CPU/RAM gauges ([#185](https://github.com/kexa-io/kxn/issues/185)) ([58bdd74](https://github.com/kexa-io/kxn/commit/58bdd74ed72c9911d7705316d81417fac3e529a0))

## [0.52.3](https://github.com/kexa-io/kxn/compare/v0.52.2...v0.52.3) (2026-09-22)


### Performance Improvements

* **watch:** gather only resource types the loaded rules reference ([#181](https://github.com/kexa-io/kxn/issues/181)) ([6773c5d](https://github.com/kexa-io/kxn/commit/6773c5dfa41b9bbfd728ad8c7532fa1898978c60))

## [0.52.2](https://github.com/kexa-io/kxn/compare/v0.52.1...v0.52.2) (2026-09-21)


### Bug Fixes

* alert dedup cache key collapses distinct resources on the same rule ([#176](https://github.com/kexa-io/kxn/issues/176)) ([97fac3c](https://github.com/kexa-io/kxn/commit/97fac3c27296053e0882347b5c5c2e717fefcbe8))
* gather_tablespaces no longer fails whole scrape on one denied tablespace ([#175](https://github.com/kexa-io/kxn/issues/175)) ([bc36bf1](https://github.com/kexa-io/kxn/commit/bc36bf105652a3f98f2f37a65545269f6772bf0a))
* MCP output truncation panic, silent secret-resolution failures, save_logs data loss ([#177](https://github.com/kexa-io/kxn/issues/177)) ([5328b8d](https://github.com/kexa-io/kxn/commit/5328b8de146361e76e4a7add5f244c3429fa1b75))

## [0.52.1](https://github.com/kexa-io/kxn/compare/v0.52.0...v0.52.1) (2026-09-21)


### Bug Fixes

* k8s pod-restart alert no longer stays stuck after a resolved incident ([#170](https://github.com/kexa-io/kxn/issues/170)) ([#171](https://github.com/kexa-io/kxn/issues/171)) ([a5a7337](https://github.com/kexa-io/kxn/commit/a5a73371d7979186798d01d160eb55c94a6ba7c7))

## [0.52.0](https://github.com/kexa-io/kxn/compare/v0.51.0...v0.52.0) (2026-07-11)


### Features

* **providers:** gather Azure by name via the Terraform provider ([#167](https://github.com/kexa-io/kxn/issues/167)) ([35263a4](https://github.com/kexa-io/kxn/commit/35263a473193f71fce3bc4f152fab9e968c55363))

## [0.51.0](https://github.com/kexa-io/kxn/compare/v0.50.0...v0.51.0) (2026-07-11)


### Features

* **providers:** native Azure ARM provider for gather/scan ([#164](https://github.com/kexa-io/kxn/issues/164)) ([28c80bb](https://github.com/kexa-io/kxn/commit/28c80bb78cd9fcf913fb72bffed6ef74573be80f))


### Bug Fixes

* **docker:** add kxn-wasm manifest and stub to build stages ([#163](https://github.com/kexa-io/kxn/issues/163)) ([415b53c](https://github.com/kexa-io/kxn/commit/415b53c03a8e15fd3f557176f472ffc5a8a610c3))

## [0.50.0](https://github.com/kexa-io/kxn/compare/v0.49.0...v0.50.0) (2026-07-08)


### Features

* **wasm:** kxn-wasm package — rule engine bindings for JS runtimes ([#159](https://github.com/kexa-io/kxn/issues/159)) ([e081223](https://github.com/kexa-io/kxn/commit/e0812237aa93cb2790d588fbdd3a205c13eae36f))


### Bug Fixes

* **deps:** resolve security audit failures ([#160](https://github.com/kexa-io/kxn/issues/160)) ([5a5d593](https://github.com/kexa-io/kxn/commit/5a5d5938709e2b3207a25f360589de356a951bae))

## [0.49.0](https://github.com/kexa-io/kxn/compare/v0.48.0...v0.49.0) (2026-06-29)


### Features

* **graph:** Kubernetes topology provider ([#155](https://github.com/kexa-io/kxn/issues/155)) ([6bdf799](https://github.com/kexa-io/kxn/commit/6bdf799d918ba5074855151acc3920a1306cdba3))

## [0.48.0](https://github.com/kexa-io/kxn/compare/v0.47.0...v0.48.0) (2026-06-29)


### Features

* **graph:** GCP collection via Cloud Asset Inventory (full coverage) ([#152](https://github.com/kexa-io/kxn/issues/152)) ([d60f757](https://github.com/kexa-io/kxn/commit/d60f757a834bd221c05b452180873dc44c994c1c))
* **graph:** scan all accessible Azure subscriptions when none is given ([#151](https://github.com/kexa-io/kxn/issues/151)) ([0a1e604](https://github.com/kexa-io/kxn/commit/0a1e6044900602a2700ddf87043a393ce112d3c0))

## [0.47.0](https://github.com/kexa-io/kxn/compare/v0.46.2...v0.47.0) (2026-06-26)


### Features

* **graph:** AWS provider (relations from Config/Cloud Control JSON) ([#146](https://github.com/kexa-io/kxn/issues/146)) ([9b59241](https://github.com/kexa-io/kxn/commit/9b5924195315bc30f7abce11b544995ab1b7f24a))
* **graph:** GCP Compute provider with URL-based relations ([#145](https://github.com/kexa-io/kxn/issues/145)) ([712a800](https://github.com/kexa-io/kxn/commit/712a800d2ccbcd0a6d439acc3e891c23d97c62b5))
* **graph:** infrastructure graph command with Azure inter-object relations ([#143](https://github.com/kexa-io/kxn/issues/143)) ([e7f4db6](https://github.com/kexa-io/kxn/commit/e7f4db6be62fb0626c72eed50f5c2b1c9143bccb))
* **graph:** promote Azure vnet subnets to first-class nodes ([#148](https://github.com/kexa-io/kxn/issues/148)) ([abcc905](https://github.com/kexa-io/kxn/commit/abcc905f1babd34b33f2e110520d64dfb8dafc94))


### Bug Fixes

* **deps:** patch postgres RUSTSEC advisories, ignore russh pending upgrade ([#147](https://github.com/kexa-io/kxn/issues/147)) ([6c89cb5](https://github.com/kexa-io/kxn/commit/6c89cb5d19cc4667a83f46f4e9abd14384d9edc2))
* **graph:** satisfy clippy -D warnings on develop ([#144](https://github.com/kexa-io/kxn/issues/144)) ([288df1b](https://github.com/kexa-io/kxn/commit/288df1bdd4117d4780eff02ace7ed33bc5d41bf7))

## [0.46.2](https://github.com/kexa-io/kxn/compare/v0.46.1...v0.46.2) (2026-06-04)


### Bug Fixes

* **save:** do not persist prometheus_metrics raw bag in resources table ([#140](https://github.com/kexa-io/kxn/issues/140)) ([1df6952](https://github.com/kexa-io/kxn/commit/1df6952ba88f4853969a45548a41b382b184f36d))

## [0.46.1](https://github.com/kexa-io/kxn/compare/v0.46.0...v0.46.1) (2026-06-04)


### Bug Fixes

* **providers/k8s:** resume log tail with sinceTime to dedupe across retries ([#135](https://github.com/kexa-io/kxn/issues/135)) ([9e6a924](https://github.com/kexa-io/kxn/commit/9e6a9246dff32c9a0bd85ff8cf79499e31830347))

## [0.46.0](https://github.com/kexa-io/kxn/compare/v0.45.0...v0.46.0) (2026-06-04)


### Features

* **providers/k8s:** K8S_RESTART_EXCLUDE_POD_PATTERNS for cluster_stats ([#132](https://github.com/kexa-io/kxn/issues/132)) ([a37a8a9](https://github.com/kexa-io/kxn/commit/a37a8a9bceefb7fb10c6bf38c804f378a21fdfbd))

## [0.45.0](https://github.com/kexa-io/kxn/compare/v0.44.0...v0.45.0) (2026-06-04)


### Features

* **rules/k8s:** pod-level restart + OOMKilled rules ([#129](https://github.com/kexa-io/kxn/issues/129)) ([63288c3](https://github.com/kexa-io/kxn/commit/63288c3aa95cc181f6d4d4ccb50a335b57508462))

## [0.44.0](https://github.com/kexa-io/kxn/compare/v0.43.0...v0.44.0) (2026-06-03)


### Features

* **providers/k8s:** exclude namespaces/pod patterns + fix Completed re-tail ([#126](https://github.com/kexa-io/kxn/issues/126)) ([9ccecde](https://github.com/kexa-io/kxn/commit/9ccecdef5b51acfcb4135775986a4c9c15c3fdcb))

## [0.43.0](https://github.com/kexa-io/kxn/compare/v0.42.0...v0.43.0) (2026-05-26)


### Features

* **providers:** forgejo pipelines collector + Grafana dashboard ([#122](https://github.com/kexa-io/kxn/issues/122)) ([87523d8](https://github.com/kexa-io/kxn/commit/87523d829b6109fd19e439f2630bc6c3143d999a))

## [0.42.0](https://github.com/kexa-io/kxn/compare/v0.41.0...v0.42.0) (2026-05-26)


### Features

* **alerts:** add Google Chat webhook backend ([97e5f56](https://github.com/kexa-io/kxn/commit/97e5f56263ad280ef715608e2a20ab82800715e9))
* **alerts:** add Google Chat webhook backend ([9bba2c9](https://github.com/kexa-io/kxn/commit/9bba2c9746c70d448e05807a25f68f1e13c859fa))
* **providers/googleworkspace:** 5 more audit rules + external write detection ([b8890d7](https://github.com/kexa-io/kxn/commit/b8890d7030d321ed11f31046ee3a60f3afff9d3e))
* **providers/googleworkspace:** SPF/DKIM/DMARC email authentication audit ([f3855dd](https://github.com/kexa-io/kxn/commit/f3855ddd768f7f2989e38d3ae4b14f6c73d8f145))
* **providers/googleworkspace:** SPF/DKIM/DMARC email authentication audit ([d3cf1d9](https://github.com/kexa-io/kxn/commit/d3cf1d997aa33106e26a52f47538785597069e87))
* **providers/postgresql:** expose longest_xact_age_seconds in db_stats ([#110](https://github.com/kexa-io/kxn/issues/110)) ([dd09b0a](https://github.com/kexa-io/kxn/commit/dd09b0ac4aff571087ae76fff656d5c8d80c0046))
* **providers/ssh:** expose disk inode usage in system_stats ([#115](https://github.com/kexa-io/kxn/issues/115)) ([af4b7f8](https://github.com/kexa-io/kxn/commit/af4b7f8b799261b7c2b0ee275d796bd03051bc07))
* **providers/ssh:** expose systemd active/sub/load state ([#116](https://github.com/kexa-io/kxn/issues/116)) ([b31287c](https://github.com/kexa-io/kxn/commit/b31287c9003bbac6fe6ba6445486b5806dc7031c))
* **providers:** add native Google Workspace provider ([71a58ca](https://github.com/kexa-io/kxn/commit/71a58ca3f70f662d911b17dcb50254f808dffbfc))
* **providers:** add native Google Workspace provider ([11e983b](https://github.com/kexa-io/kxn/commit/11e983b4a18db9d816c38d82108b57421b20c9ed))
* **providers:** expand Google Workspace provider to full API surface ([09ac87a](https://github.com/kexa-io/kxn/commit/09ac87a4e77f6a6346c6010c9ecfde7624a18486))
* **rules:** add NIS2 and DORA compliance coverage ([#109](https://github.com/kexa-io/kxn/issues/109)) ([e464eda](https://github.com/kexa-io/kxn/commit/e464edaa5c9b3f87b135e1387d9ad55a7782e49d))
* **rules:** secret rotation packs for GCP, AWS, Azure, Vault ([#117](https://github.com/kexa-io/kxn/issues/117)) ([e234ee6](https://github.com/kexa-io/kxn/commit/e234ee6214ea0baf0b0599cb04ffaea76050750e))
* **save:** inline configurable retention for postgres time-series tables ([#114](https://github.com/kexa-io/kxn/issues/114)) ([b416804](https://github.com/kexa-io/kxn/commit/b41680432d34a93f5b4ffd172364e8bfb9c1ea00))
* **watch/discord:** surface PVC, Pod, Container, Scope in embed ([#108](https://github.com/kexa-io/kxn/issues/108)) ([f0b24d3](https://github.com/kexa-io/kxn/commit/f0b24d31619e5b7493518e3e77a4c8677ef09c3d))


### Bug Fixes

* **cli/rules:** surface real GitHub errors and honour GITHUB_TOKEN ([#118](https://github.com/kexa-io/kxn/issues/118)) ([a5c481e](https://github.com/kexa-io/kxn/commit/a5c481eb5437bbd008569155a72041c0fc5bc090))
* **deps:** bump lettre 0.11.19 -&gt; 0.11.22 for RUSTSEC-2026-0141 ([b74895a](https://github.com/kexa-io/kxn/commit/b74895a3eafd5f13956a09aa09052daff8a9272b))
* **providers/azurerm:** surface workaround on InvalidApiVersionParameter ([#119](https://github.com/kexa-io/kxn/issues/119)) ([18b9a08](https://github.com/kexa-io/kxn/commit/18b9a08352c6f11595319a4829361630ee8e54e2))
* **providers/googleworkspace:** do not flag iOS devices as unencrypted ([1531ea0](https://github.com/kexa-io/kxn/commit/1531ea06d25f820f3857b5e99d2ea48186027d67))
* **providers/kubernetes:** clippy 1.95 doc_lazy_continuation + map_identity ([ab96114](https://github.com/kexa-io/kxn/commit/ab9611425ab9b83e18edfc8ae3bbb54ed651f818))

## [0.41.0](https://github.com/kexa-io/kxn/compare/v0.40.0...v0.41.0) (2026-05-06)


### Features

* **gather:** dynamic 'list' mode — auto-discover cloud resource types ([d5878c7](https://github.com/kexa-io/kxn/commit/d5878c7e6763add4324afe745e5da37c30fee710))
* **gather:** dynamic 'list' mode — zero hardcoded resource lists ([9dc1632](https://github.com/kexa-io/kxn/commit/9dc1632d3dfb9c30af55cef3135607b663ff0306))
* **watch:** persist gather() output in resources on every cycle ([#102](https://github.com/kexa-io/kxn/issues/102)) ([b89c146](https://github.com/kexa-io/kxn/commit/b89c146009f62b780f1d6106ecfaa3cb56fb23df))

## [0.40.0](https://github.com/kexa-io/kxn/compare/v0.39.0...v0.40.0) (2026-05-06)


### Features

* **alerts/discord:** include offending object identity in embed ([#95](https://github.com/kexa-io/kxn/issues/95)) ([37c16d3](https://github.com/kexa-io/kxn/commit/37c16d32df844cd1fc5f4b846f43fa7a176d42be))
* **deploy:** kxn-stack helm chart + 19 grafana dashboards + collectors ([040fce8](https://github.com/kexa-io/kxn/commit/040fce8fbf595d3d97f1cec48e7cc59f224d76af))
* **kxn-stack:** multi-backend support (postgres / loki / mongo) ([05e831e](https://github.com/kexa-io/kxn/commit/05e831e21640b21bc427163fa6f2945ff7833ae8))
* **providers/k8s:** 9 new probes to push observability coverage to 100% ([9b33925](https://github.com/kexa-io/kxn/commit/9b33925c933f1318502f23b5fc5f20c308b222b0))
* **providers/k8s:** add disk_usage probe (kubelet stats summary) ([bf3aec0](https://github.com/kexa-io/kxn/commit/bf3aec0790a5397ac166803c7b8a2b05a6647aaf))
* **providers/k8s:** add k8s_jobs probe (status timeline) ([7f212e4](https://github.com/kexa-io/kxn/commit/7f212e424d3a5d187ca1f2ae62737a930884ed5d))
* **providers/k8s:** add netpol_coverage probe ([8cf4fac](https://github.com/kexa-io/kxn/commit/8cf4faceab493b467824d9c616d43b80d65a8014))
* **providers/k8s:** add pod_resource probe (per-container metrics) ([7893811](https://github.com/kexa-io/kxn/commit/789381179b65351347af81d790dd1007c8f8d34c))
* **providers/k8s:** add tls_certs probe (parse PEM, expiry metadata) ([8ea4fc0](https://github.com/kexa-io/kxn/commit/8ea4fc035a6420f7a627c948afe56b1ab8684532))
* **providers/k8s:** full coverage probes (Sprints 1-4 — 18 new probes) ([c9db247](https://github.com/kexa-io/kxn/commit/c9db247bae8f1e35e7cdda1a482e44ad9426ff44))
* **providers:** prometheus exposition format scraper ([#91](https://github.com/kexa-io/kxn/issues/91)) ([ccecd8a](https://github.com/kexa-io/kxn/commit/ccecd8ad286f837ca244672f55f379d1ad29741c))
* **watch/discord:** rich embed with target/object/resource/node ([#99](https://github.com/kexa-io/kxn/issues/99)) ([a4c19e4](https://github.com/kexa-io/kxn/commit/a4c19e406873950152b4b55229801567d95ac8bd))


### Bug Fixes

* **dashboards/postgres:** align metric names with kxn-monitor save schema ([e2b984b](https://github.com/kexa-io/kxn/commit/e2b984bfebae30cd79ae67a7bbd0d3a45aa81d0a))
* **kxn-stack:** add logs-collector + tags jsonb for dashboards ([4c0eae8](https://github.com/kexa-io/kxn/commit/4c0eae8f7eec39ab162a154b8b5324da2f6a83b6))
* **save:** include monitoring probes in METRIC_RESOURCE_TYPES whitelist ([0e30e52](https://github.com/kexa-io/kxn/commit/0e30e52a696387eae3ed69097a81022f99727332))
* **watch/discord:** read K8s metadata.name in webhook payload ([#97](https://github.com/kexa-io/kxn/issues/97)) ([28ba728](https://github.com/kexa-io/kxn/commit/28ba728543326a75043d7c935cf4be91531c38e0))

## [0.39.0](https://github.com/kexa-io/kxn/compare/v0.38.0...v0.39.0) (2026-05-04)


### Features

* **k8s:** add 8 missing resource types for full cluster coverage ([#86](https://github.com/kexa-io/kxn/issues/86)) ([fbf1a89](https://github.com/kexa-io/kxn/commit/fbf1a89ad558602a78c2c15133533670ec5915e9))
* **k8s:** real-time pod log streaming via watch+follow ([#84](https://github.com/kexa-io/kxn/issues/84)) ([3a93318](https://github.com/kexa-io/kxn/commit/3a9331850e0631bec909a45e1e858eab6631fcbd))

## [0.38.0](https://github.com/kexa-io/kxn/compare/v0.37.0...v0.38.0) (2026-05-03)


### Features

* **providers:** add local:// subprocess provider ([#78](https://github.com/kexa-io/kxn/issues/78)) ([e904d77](https://github.com/kexa-io/kxn/commit/e904d773afd69d651efc87dc248cdc80b9ea8cbe))


### Bug Fixes

* **ci:** Windows build continue-on-error + Create Release runs even if Windows fails ([9866578](https://github.com/kexa-io/kxn/commit/98665780b26ef23799c0fd70b1171aa369545e97))
* **providers:** file_permissions resource exposes uid/gid + dot-path lookup ([#79](https://github.com/kexa-io/kxn/issues/79)) ([a464844](https://github.com/kexa-io/kxn/commit/a464844e9934b7144c2a00de31948957b1069b43))
* **providers:** gate docker provider behind #[cfg(unix)] ([865b0be](https://github.com/kexa-io/kxn/commit/865b0be8ab11dcaa25bc00c5e01357a378bbe072))
* **providers:** load cluster CA bundle for in-cluster K8s TLS ([#80](https://github.com/kexa-io/kxn/issues/80)) ([03c57f6](https://github.com/kexa-io/kxn/commit/03c57f6175435cfcfe4e6683f7706953ac526193))

## [0.37.0](https://github.com/kexa-io/kxn/compare/v0.36.0...v0.37.0) (2026-04-23)


### Features

* **azure-arm:** support AZURE_ACCESS_TOKEN env var for az cli / CI tokens ([8fa807c](https://github.com/kexa-io/kxn/commit/8fa807c6c84b7e158992b17e5bcee72016726505))
* SP secret rotation (Azure) + SA key rotation (GCP) ([#76](https://github.com/kexa-io/kxn/issues/76)) ([031520b](https://github.com/kexa-io/kxn/commit/031520b1628154215c61f342f596b16a2be1b6f7))
* **webhook:** fetch real Azure resource from ARM API on Event Grid events ([507506f](https://github.com/kexa-io/kxn/commit/507506ff0d7f4071b612c525f11aba99f6d98568))
* **webhook:** log scan result after each Azure event ([2aa713e](https://github.com/kexa-io/kxn/commit/2aa713e14707468ba9d3a505bb80b2535215819b))


### Bug Fixes

* **azure-arm:** normalize ARM JSON to Terraform-style fields for CIS rules ([316c431](https://github.com/kexa-io/kxn/commit/316c4317a55f92ef1f90efb23ba32b23c807b8db))
* **webhook:** filter rules by ARM resource type before scanning ([946b4d5](https://github.com/kexa-io/kxn/commit/946b4d5bd609d353d6d7d110084c254b6d3cf43e))
* **webhook:** skip scan when ARM fetch fails or resource type is unsupported ([2d08aac](https://github.com/kexa-io/kxn/commit/2d08aaca01b4cd05ef38ba731c322d1572c3ba6f))
* **webhook:** treat 'azure' and 'azurerm' as equivalent provider names ([0af5e7d](https://github.com/kexa-io/kxn/commit/0af5e7d30d50927a3ccd2655dc5502e9f2fb0d1c))

## [0.35.0](https://github.com/kexa-io/kxn/compare/v0.34.0...v0.35.0) (2026-04-22)


### Features

* **kubernetes:** add CPU/memory numeric fields and node resource monitoring rules ([#72](https://github.com/kexa-io/kxn/issues/72)) ([1aebb1f](https://github.com/kexa-io/kxn/commit/1aebb1f3a76a4e6c4a841e57629737ec7da31ef7))


### Bug Fixes

* improve Discord alert message with pod name and clean condition format ([#71](https://github.com/kexa-io/kxn/issues/71)) ([9afb4d3](https://github.com/kexa-io/kxn/commit/9afb4d38e94b053b31525e2414aac375c8fd9d36))

## [0.34.0](https://github.com/kexa-io/kxn/compare/v0.33.0...v0.34.0) (2026-04-22)


### Features

* Kubernetes pod-monitor deployment with Discord alerting ([32019da](https://github.com/kexa-io/kxn/commit/32019da210bc40d2763c39ff5f31ed932a797d56))
* Kubernetes pod-monitor with Discord alerting ([47a429f](https://github.com/kexa-io/kxn/commit/47a429f0fef12d557c68bfb8c40ea9e56f8344b8))
* Kubernetes pod-monitor with Discord alerting ([47a429f](https://github.com/kexa-io/kxn/commit/47a429f0fef12d557c68bfb8c40ea9e56f8344b8))

## [0.33.0](https://github.com/kexa-io/kxn/compare/v0.32.0...v0.33.0) (2026-04-22)


### Miscellaneous Chores

* release 0.33.0 ([f78b441](https://github.com/kexa-io/kxn/commit/f78b441906731c5c257ba4c5943054763d92ef31))

## [0.32.0](https://github.com/kexa-io/kxn/compare/v0.31.0...v0.32.0) (2026-04-13)


### Features

* parse HTTP security headers (HSTS, CSP, cookies) + http_version ([0e1a456](https://github.com/kexa-io/kxn/commit/0e1a456e926096fad3bdfc9e5374595232f40dfc))
* RHEL family support via AlmaLinux errata (covers RHEL/Rocky/Alma/CentOS/Oracle) ([3c4b789](https://github.com/kexa-io/kxn/commit/3c4b789f72f6e00d2f73f29cece885e0c5788c0e))

## [0.31.0](https://github.com/kexa-io/kxn/compare/v0.30.0...v0.31.0) (2026-04-13)


### Features

* add Alpine + Ubuntu security tracker sync (Ubuntu endpoint unreliable, Alpine works) ([74d91f7](https://github.com/kexa-io/kxn/commit/74d91f7da73667f9531a9d7dceaf8a209830ed5c))
* auto-download rules on first run + rules cached in ~/.cache/kxn/rules ([d4412d2](https://github.com/kexa-io/kxn/commit/d4412d2f1374b16fbcb229f03a187490ab7266b2))
* Debian security tracker integration for accurate CVE detection ([630a18c](https://github.com/kexa-io/kxn/commit/630a18c36a3c6138bc1896fee38d6fb7399b8360))
* kxn rules update command + clearer rule count output ([b2ec9de](https://github.com/kexa-io/kxn/commit/b2ec9de6393e7e4d5b70ed75fb3eb05e703e168f))
* kxn update command — binary + rules + CVE DB ([a12b67c](https://github.com/kexa-io/kxn/commit/a12b67ca844e81fc1189869c27ac2052311155a4))
* numbered rules in compact output + logs demo GIF ([38e57c2](https://github.com/kexa-io/kxn/commit/38e57c2604bdcb7114484f3239c3d1f9ce220273))
* per-target CVE exclusions (CVE_EXCLUDE_PACKAGES / CVE_EXCLUDE_PATTERNS) ([b64d001](https://github.com/kexa-io/kxn/commit/b64d0011fd8e8890d81281d2aad932abc1d4f36b))
* token-optimized output modes + demo GIFs ([c2403d5](https://github.com/kexa-io/kxn/commit/c2403d5fcbebf1616fd69e553845e070c27c4abe))
* Ubuntu OVAL XML ingestion (29K advisories for bionic/focal/jammy/noble) ([73a00df](https://github.com/kexa-io/kxn/commit/73a00df67b4b3f9292193eda306d92783f1513f7))


### Bug Fixes

* CVE lookup uses exact package name match (no more false positives) ([fb86dfc](https://github.com/kexa-io/kxn/commit/fb86dfc3e2e43d0f7fe328504b9b21b48076e955))
* global rules dir + load all provider rules by default ([a9995de](https://github.com/kexa-io/kxn/commit/a9995dedafd0c48e5aeda43c84d4849bee5dadba))
* k8s_master_config returns empty when not installed + fix remediate data flattening ([5c1efa8](https://github.com/kexa-io/kxn/commit/5c1efa8ca4676deb1d7d5aa9a577378596d8e13a))
* lookup_product returns 'id' not 'cve_id' — filter was never triggering ([ac80cc5](https://github.com/kexa-io/kxn/commit/ac80cc500961bd9b70535ae2abf6069475ebfea5))
* redesign remediate output — grouped by category, descriptions, cleaner format ([971f2a6](https://github.com/kexa-io/kxn/commit/971f2a6c1c02dc65c32cae70d987d38afeb199f5))
* remediate executes on remote target via SSH + colors + ia output mode ([d28e095](https://github.com/kexa-io/kxn/commit/d28e09505efdb1dc883de9b9e0c3805274b6b070))
* remediate now finds rules in ~/.cache + update README with real scan output ([1bf369d](https://github.com/kexa-io/kxn/commit/1bf369d54073dea91570d0087af844c6df7638b9))
* rules cache in ~/.cache/kxn/rules + show resource type in output ([6d1bc0a](https://github.com/kexa-io/kxn/commit/6d1bc0a05f9aa08c8d207caefd2b3eb344f829f9))
* skip CVEs tracked for a different package in the same distro release ([3ee20d9](https://github.com/kexa-io/kxn/commit/3ee20d978c9ba09fdb5f39d7008a783663ec3eb3))
* skip rules for resources not present (don't flag uninstalled tools) ([7c138fd](https://github.com/kexa-io/kxn/commit/7c138fd644f19b75d991182e9862aae503eba1c2))
* use Debian source package name for distro CVE filtering ([eb999d3](https://github.com/kexa-io/kxn/commit/eb999d30ff67bc7def1f54c4aca75ecebd4a188a))

## [0.30.0](https://github.com/kexa-io/kxn/compare/v0.29.0...v0.30.0) (2026-04-12)


### Features

* add --json flag to scan command ([#5](https://github.com/kexa-io/kxn/issues/5)) ([a660ebd](https://github.com/kexa-io/kxn/commit/a660ebdcf20425870958b3060b6b617078cfcd45))
* add --save flag with URI-based save backends ([#21](https://github.com/kexa-io/kxn/issues/21)) ([cf9722f](https://github.com/kexa-io/kxn/commit/cf9722f529b78d1228d468c4262c6b48bb0b58ef))
* add `kxn logs` command for centralized log collection from SSH fleet ([#44](https://github.com/kexa-io/kxn/issues/44)) ([3ff8c14](https://github.com/kexa-io/kxn/commit/3ff8c14595497d92f53e2035b5f84aca910e88bc))
* add 7 event-driven save backends (Kafka, Event Hubs, SNS, Pub/Sub, Redis, Splunk HEC, InfluxDB) ([c1d1b0b](https://github.com/kexa-io/kxn/commit/c1d1b0b04fc2991983239992a3487988ec8dbaeb))
* add 8 alert backends (email, SMS, Teams, Jira, PagerDuty, Opsgenie, ServiceNow, Linear) ([#22](https://github.com/kexa-io/kxn/issues/22)) ([1ac7a42](https://github.com/kexa-io/kxn/commit/1ac7a4209297691da6cb789f1df5a511942bd218))
* add 885 compliance rules, gRPC provider, and multi-framework mapping ([7e651c9](https://github.com/kexa-io/kxn/commit/7e651c9910776a56e1a615ca5d470b2cd79dfbeb))
* add apply_to filter on rules to target specific resources by name ([#23](https://github.com/kexa-io/kxn/issues/23)) ([f85b447](https://github.com/kexa-io/kxn/commit/f85b447b68c7abcaae8940dfdb01ead0ab9fb085))
* add CIS rules for AWS/Azure/GCP/GitHub + enhance MCP scan ([7e3f99e](https://github.com/kexa-io/kxn/commit/7e3f99ef2462239dbc36ab17ecda30e6eb5e9077))
* add CLI remediate command ([6a98400](https://github.com/kexa-io/kxn/commit/6a9840022fd6a390ad04fcf43f3ecc0e34a6d270))
* add compliance framework mapping and remediation actions ([#11](https://github.com/kexa-io/kxn/issues/11)) ([fb189b3](https://github.com/kexa-io/kxn/commit/fb189b31a89dae9f60b3c584f5360a44aa0e699c))
* add HTML output format with dark theme report ([7abc2ac](https://github.com/kexa-io/kxn/commit/7abc2ac6d5bed7815835a3d645b4b42d344b0766))
* add install.sh for private repo distribution ([cf380f4](https://github.com/kexa-io/kxn/commit/cf380f4a1c33df0951af8a84acab3431813f54f0))
* add K8s metrics, logs, jobs, HPA + fix scan exit flush ([48162e8](https://github.com/kexa-io/kxn/commit/48162e8b0f37a2fb15481cea02203119e28cd3ec))
* add Kubernetes and Helm profiles, fix msgpack DynamicPseudoType decoding ([94134a0](https://github.com/kexa-io/kxn/commit/94134a03082ac987f9e60622cc33fdae99be05a8))
* add monitoring, cloud providers, save backends, init, watch webhooks ([fcbd1cc](https://github.com/kexa-io/kxn/commit/fcbd1ccb42f021cfdfe5ccc2a7c8e598c6ba7519))
* add monitoring, cloud providers, save backends, init, watch webhooks ([#1](https://github.com/kexa-io/kxn/issues/1)) ([80055c0](https://github.com/kexa-io/kxn/commit/80055c0fc789f18bc1f84dc3b705732a737fb477))
* add native GitHub provider with 8 resource types ([c30b861](https://github.com/kexa-io/kxn/commit/c30b861da5e914ebb2d8ebe789ab6fa7099932ee))
* add oracle:// URI support in parse_target_uri and fix MONGODB_URI ([c8ad7e8](https://github.com/kexa-io/kxn/commit/c8ad7e82c72a86c119fb1d45174d0a44d0dfa23c))
* add output formats — json, csv, toml, minimal (colorized) ([f749d27](https://github.com/kexa-io/kxn/commit/f749d2763e29a37c4b9d3cfeb901b76787a96200))
* add provider profiles for AWS, Azure, GCP, GitHub, Cloudflare, Datadog ([470fa43](https://github.com/kexa-io/kxn/commit/470fa43bf9c21df941aca00a633211e06d76150e))
* add provider profiles for O365 and Google Workspace ([4c83ad7](https://github.com/kexa-io/kxn/commit/4c83ad7c6881bb148fcad72c24b94200a4bdf58a))
* add Proxmox support, SSH packages, fix NOT_ANY condition ([#7](https://github.com/kexa-io/kxn/issues/7)) ([8c8347a](https://github.com/kexa-io/kxn/commit/8c8347a7c6d4e9288f18afb9fc0656ca03cf08b3))
* add README.md and monitor unit tests (19 tests) ([4202df3](https://github.com/kexa-io/kxn/commit/4202df3da9b79f3070290da17c8d42bdd7b4fb7a))
* add SARIF output format for GitHub Security integration ([#14](https://github.com/kexa-io/kxn/issues/14)) ([e45a387](https://github.com/kexa-io/kxn/commit/e45a3873fab5e0c5eb131a0a2df33c0cbd622f00))
* add Splunk On-Call, Zendesk, and Kafka alert backends ([20b391e](https://github.com/kexa-io/kxn/commit/20b391e5031cef9532f1f8ad8a3af1e42f83a937))
* add URI-based quick scan and monitoring daemon ([5f1ec68](https://github.com/kexa-io/kxn/commit/5f1ec68be40139bb37c6704c25070a1935d736aa))
* add Vault profile (4 types: auth_backends, namespaces, kv_secrets, pki_issuers) ([4dc207c](https://github.com/kexa-io/kxn/commit/4dc207cff7bcec0fdea190a5591d6a2f66ec956d))
* add webhook server for reactive compliance (kxn serve --webhook) ([9754d82](https://github.com/kexa-io/kxn/commit/9754d82ceba51691f50dfc9989138ac8e93b5eae))
* add Windows x86_64 build target ([ea35011](https://github.com/kexa-io/kxn/commit/ea350112cdf68bd0d305f549525a5f480fe616bf))
* add Windows x86_64 build target ([65fc406](https://github.com/kexa-io/kxn/commit/65fc4069c3b52659a4188e3a5eba5f80b8645067))
* agent tools integration — 9 agents + tool schema export ([1d1be05](https://github.com/kexa-io/kxn/commit/1d1be05510a2551848a9da2e5733cdeb8e0b8337))
* colorized remediate output + scanning spinner ([0dc441a](https://github.com/kexa-io/kxn/commit/0dc441aa396dc5f01a06a2875a3cae1893e27741))
* CVE detection + output formats ([af8703a](https://github.com/kexa-io/kxn/commit/af8703aaf593c2338db01892b68c3d95a6a6d5a2))
* CVE detection on SSH packages via local SQLite DB ([ed92138](https://github.com/kexa-io/kxn/commit/ed92138e4c45f538552a88fb2e18ae2bda64e524))
* DBA administration mode for PostgreSQL, MySQL, Oracle, MongoDB ([06d5869](https://github.com/kexa-io/kxn/commit/06d5869a2b88be365926073a8d3ef43a9dc93f19))
* enrich profiles with comprehensive data sources from agent research ([0dce4ec](https://github.com/kexa-io/kxn/commit/0dce4ec7f0dc34ee38f0fbe2b9e098963d877729))
* expand Kubernetes native provider with 9 new resource types + CIS rules ([#13](https://github.com/kexa-io/kxn/issues/13)) ([5e8953e](https://github.com/kexa-io/kxn/commit/5e8953eb04e1b2c481528f692e35beb7ea5e0348))
* **github:** expand native provider to 25 resource types ([e266bc0](https://github.com/kexa-io/kxn/commit/e266bc0f72aacdb2ecefa5cb625fc7a36e93ddb5))
* kxn MVP - rules engine, providers, CLI, MCP server ([1d3312f](https://github.com/kexa-io/kxn/commit/1d3312fa35e7311d03dd87b094014967fe4dad38))
* kxn_remediate MCP tool, multi-client init, URI credential redaction ([4fad889](https://github.com/kexa-io/kxn/commit/4fad8890f72919e09fa16ebdfc493db07f71f58f))
* kxn.toml config with mandatory/optional rule sets ([b1cdb39](https://github.com/kexa-io/kxn/commit/b1cdb39a4836f458460f166558f97dfec456ea78))
* kxn.toml config with secret interpolation, list-targets, MCP integration ([e49c7b9](https://github.com/kexa-io/kxn/commit/e49c7b90a01b2ead8b46db1ec619fd25d2d3a076))
* MCP scan with target parameter — auto gather + filter rules from kxn.toml ([d80f126](https://github.com/kexa-io/kxn/commit/d80f126ac01295d3c9aacf84c16e9269e9da2ebc))
* **mcp:** expose all 26 Kubernetes resource types in tool discovery ([d48d9c4](https://github.com/kexa-io/kxn/commit/d48d9c41aea70a7c1ce3f11eedec0a3357c71add))
* parse X.509 certificates in HTTP provider (subject, issuer, days_remaining, SANs) ([7e8e38a](https://github.com/kexa-io/kxn/commit/7e8e38a39585c6f9a0a2516fede7a3856c2fafe8))
* rule filtering with tags, include/exclude globs, and min-level ([d4ee76a](https://github.com/kexa-io/kxn/commit/d4ee76ad11bbf55b375cd7c0be10f1ec850105c4))
* S3-compatible save backends, Oracle provider fixes, 56 Oracle rules ([52a0149](https://github.com/kexa-io/kxn/commit/52a0149c601caf95722196c4f94d23a74e4c7b1a))
* table-formatted output for scan and remediate ([85abc25](https://github.com/kexa-io/kxn/commit/85abc2503583ab05cd5b70ccb4f3107f0020d19f))
* table-formatted output for scan and remediate ([57557ee](https://github.com/kexa-io/kxn/commit/57557eecf69b6818c05d9b9961c653f0a50642c1))
* wrap webhook payloads for Discord and Slack compatibility ([ee97c5b](https://github.com/kexa-io/kxn/commit/ee97c5b9851eb6e99c33019fe3cd55d57371f849))


### Bug Fixes

* 2 remaining P1 — shared HTTP client + gather_all error logging ([6ecbb96](https://github.com/kexa-io/kxn/commit/6ecbb9621f24322e723ed77330cc5577ced84978))
* 3 red-team findings — timing attack, bounded caches, integer overflow ([446b1a5](https://github.com/kexa-io/kxn/commit/446b1a542f4816cacbf8f5174bd813c0b41b3936))
* 4 P0 fixes — input validation + unwrap removal ([8d6e636](https://github.com/kexa-io/kxn/commit/8d6e636dbeeb3d04b13704fce065c70b3de04806))
* 4 P0 security and UX fixes ([0ebdd33](https://github.com/kexa-io/kxn/commit/0ebdd33b31cbb954265113124653e16e10935653))
* 7 P1 — K8s TLS, regex cache, webhook rules cache, NVD retry, signals ([f581def](https://github.com/kexa-io/kxn/commit/f581defcc53447b4497ecf8a5cd0d4dade21fedb))
* 7 P1 fixes — security, performance, reliability ([a9cb242](https://github.com/kexa-io/kxn/commit/a9cb242278202d0e15228f1ca66f54492ac3b297))
* 8 P0 security and performance fixes (round 3) ([fb10115](https://github.com/kexa-io/kxn/commit/fb10115b53bbc7e0742340792909393dbd818060))
* add missing apply_to field in test helper ([5f0932c](https://github.com/kexa-io/kxn/commit/5f0932cb56a5ff3f152459df282b5216df524aeb))
* auto-detect data sources and support --resource-type all for Terraform providers ([#10](https://github.com/kexa-io/kxn/issues/10)) ([39e71b2](https://github.com/kexa-io/kxn/commit/39e71b2d1bcacc07547e0920382cf624a61061cc))
* auto-detect SSH key from ~/.ssh when no password in URI ([92c8d30](https://github.com/kexa-io/kxn/commit/92c8d30478e2f5fc119e9783241dccb432f6680b))
* check/scan use rule.object to extract resources + type coercion ([85b19ea](https://github.com/kexa-io/kxn/commit/85b19eac76d5483461419408a13fa499b499ff31))
* **ci:** add protobuf-compiler to cross-build for ARM64 ([c27f36c](https://github.com/kexa-io/kxn/commit/c27f36cc824b236aaedd6223de5321e58a2a8c6e))
* **ci:** install protoc v28 for cross-build (proto3 optional support) ([1dd0328](https://github.com/kexa-io/kxn/commit/1dd0328b8f412a4e198cfb9cb8cf045673697493))
* clippy ptr_arg in monitor.rs ([acd4526](https://github.com/kexa-io/kxn/commit/acd4526ec4ba98425da70cb5990776d041edc60d))
* clippy single_match in pod_logs gatherer ([8de60fe](https://github.com/kexa-io/kxn/commit/8de60fef9c60cfc4bfe6f695768c4b9e41d629a6))
* clippy trim_split_whitespace and collapsible_str_replace in ssh.rs ([db1d78a](https://github.com/kexa-io/kxn/commit/db1d78adadf86347e9d945e4e26bcff87448c040))
* config simplification, MCP tools update, SSH provider improvements ([976fe83](https://github.com/kexa-io/kxn/commit/976fe8380699ce1d20cb9ed72f62be81ccc05d13))
* configure release-please for Cargo workspace ([#2](https://github.com/kexa-io/kxn/issues/2)) ([561718c](https://github.com/kexa-io/kxn/commit/561718c13d14e60ccaecfae5bd780b21e52387c1))
* CVE lookup — support wildcard vendor + show vulnerable packages ([f2bbcf9](https://github.com/kexa-io/kxn/commit/f2bbcf9a794b76248fd75624b3d2e44074bb00fd))
* gate UnixStream and service_fn imports behind #[cfg(unix)] for Windows build ([63339a9](https://github.com/kexa-io/kxn/commit/63339a9dade922b5e1c8beaf025f737e3742b0b0))
* host binaries on public homebrew-tap releases ([3e3b9de](https://github.com/kexa-io/kxn/commit/3e3b9de0e857e84c18caff90d170feb814f83db5))
* HTTP gather returns clear errors instead of null values ([#15](https://github.com/kexa-io/kxn/issues/15)) ([eaac16d](https://github.com/kexa-io/kxn/commit/eaac16dfb7dffe8ef0a7786045eb804b30691983))
* last 2 P1 — shared HTTP client + gather error logging ([035e8e1](https://github.com/kexa-io/kxn/commit/035e8e158cdeed80dbe0bafd4296d1ff4daf620b))
* P0 round 2 — input validation + panic prevention ([ecb320b](https://github.com/kexa-io/kxn/commit/ecb320ba4ee5d75f2ada13b3710752fdd745b157))
* P0 round 3 — zip/tar traversal, webhook auth, TF timeout, DB transactions ([373ccbc](https://github.com/kexa-io/kxn/commit/373ccbc3104f5d797c722970f9b892c02d660488))
* P0 security — TLS, SSH host key, SQL injection, UX ([a9f52e3](https://github.com/kexa-io/kxn/commit/a9f52e3baf237ce98936be574337c96314ed0455))
* red-team — timing attack, bounded caches, integer overflow ([e85c805](https://github.com/kexa-io/kxn/commit/e85c805ee3599ea34b363465a6b39f246b39b553))
* release workflow cross-compilation and macos runner ([b2f9654](https://github.com/kexa-io/kxn/commit/b2f96542a7a4e4f2325d02ac285dcf94255683b1))
* release-please tag format ([f314b51](https://github.com/kexa-io/kxn/commit/f314b5182b5c45436f6bfa8cdaa9d3d329fbca8a))
* release-please tag format — remove component prefix, handle kxn-v prefix in version ([76e8318](https://github.com/kexa-io/kxn/commit/76e83185bcaab83908decfb230ddbdc398e05c23))
* remediate accepts numbers (--rule 1 --rule 3) in addition to rule names ([d2deaff](https://github.com/kexa-io/kxn/commit/d2deaff5c9b1c516c460763ff20c9321672023d5))
* remove aarch64-linux target from release (needs cross toolchain) ([24af3d6](https://github.com/kexa-io/kxn/commit/24af3d6dc47590290934351db67bd113b55122ec))
* rename watch config field to avoid clap global arg conflict ([d566669](https://github.com/kexa-io/kxn/commit/d5666693069a59e8c6fc306e58be8e4be186b0d8))
* replace remaining 5 reqwest::Client::new() with shared_client() ([653e889](https://github.com/kexa-io/kxn/commit/653e8896227973d69f4b23cdd1c5196a6938ef64))
* resolve ${ENV} vars in MCP server and move secrets out of kxn.toml ([1e05ce5](https://github.com/kexa-io/kxn/commit/1e05ce54ce90e6a18f2ae2e904a7a365e8aaca38))
* resolve all clippy warnings for CI ([f4e4e25](https://github.com/kexa-io/kxn/commit/f4e4e257061934493a42cefdd46f156df6660b5d))
* resolve clap conflict between global --config and watch --config ([2a1eab2](https://github.com/kexa-io/kxn/commit/2a1eab239a9e630f2459781a81d1632e58d8bd06))
* resolve clippy warnings breaking CI ([#8](https://github.com/kexa-io/kxn/issues/8)) ([3a62d12](https://github.com/kexa-io/kxn/commit/3a62d12dda6ddf506d4bb8e73653071a58fbbbce))
* round 2 audit — security, error handling, dedup ([6b06fce](https://github.com/kexa-io/kxn/commit/6b06fceafe222262007d8424a649de3973245da2))
* security, performance, and error handling fixes from 5-agent audit ([38fc72f](https://github.com/kexa-io/kxn/commit/38fc72f1d08db4f8e8cf5eee3a791171188cded9))
* tolerant TOML parsing and flexible ComplianceRef fields for MCP scan ([d418c38](https://github.com/kexa-io/kxn/commit/d418c3894cde76de5478bf80c5979254448b4777))
* try sudo sshd -T first for effective sshd config ([774f83e](https://github.com/kexa-io/kxn/commit/774f83ec919cf35c2987b11d191362905ef3bff5))
* use GitHubPrivateRepositoryReleaseDownloadStrategy for homebrew ([b79d14f](https://github.com/kexa-io/kxn/commit/b79d14fdf7d3adff688983f05f040fc4fecf213b))
* use MONGODB_URI instead of MONGO_URI in parse_target_uri ([4a18f7f](https://github.com/kexa-io/kxn/commit/4a18f7f1afaac8f124133d229eea8aa4a6ce1393))
* use simple release-type for Cargo workspace compatibility ([#3](https://github.com/kexa-io/kxn/issues/3)) ([217f677](https://github.com/kexa-io/kxn/commit/217f677d2500a275a9af21e6c0dea433e9dc6e60))


### Performance Improvements

* fix 3 P1 performance issues ([59d3606](https://github.com/kexa-io/kxn/commit/59d3606a0804fec856358f118cbaeedec4f158ef))
* MySQL regex cache, glob cache, CVE JOIN query ([46da62a](https://github.com/kexa-io/kxn/commit/46da62a2ee8fee202986b61e0ba5d23425ba8b99))

## [0.29.0](https://github.com/kexa-io/kxn/compare/v0.28.0...v0.29.0) (2026-04-03)


### Features

* add --json flag to scan command ([#5](https://github.com/kexa-io/kxn/issues/5)) ([2f9744f](https://github.com/kexa-io/kxn/commit/2f9744f9fb61c70d756df6a9beeaa1e121becbcf))
* add --save flag with URI-based save backends ([#21](https://github.com/kexa-io/kxn/issues/21)) ([ca86277](https://github.com/kexa-io/kxn/commit/ca862775fe563e475ca8abd074962e7f7d5a9659))
* add 7 event-driven save backends (Kafka, Event Hubs, SNS, Pub/Sub, Redis, Splunk HEC, InfluxDB) ([d25e14d](https://github.com/kexa-io/kxn/commit/d25e14d15a9786a329c5a3457d9dd8a2d68814c3))
* add 8 alert backends (email, SMS, Teams, Jira, PagerDuty, Opsgenie, ServiceNow, Linear) ([#22](https://github.com/kexa-io/kxn/issues/22)) ([4ab5380](https://github.com/kexa-io/kxn/commit/4ab5380ccc7f56df535f6914aa2da49aedaf2f5d))
* add 885 compliance rules, gRPC provider, and multi-framework mapping ([7d34e50](https://github.com/kexa-io/kxn/commit/7d34e50a22ffd2eaaae7857467fe0c29439362db))
* add apply_to filter on rules to target specific resources by name ([#23](https://github.com/kexa-io/kxn/issues/23)) ([52a424c](https://github.com/kexa-io/kxn/commit/52a424c7251bb77635b6cae7277de0e36506c9e4))
* add CIS rules for AWS/Azure/GCP/GitHub + enhance MCP scan ([8eff94c](https://github.com/kexa-io/kxn/commit/8eff94cfa85294fef4438cd5774b494a662e63f7))
* add CLI remediate command ([f23de9f](https://github.com/kexa-io/kxn/commit/f23de9f4b34a27de3fb1c3e26cb6b2cf93f45a09))
* add compliance framework mapping and remediation actions ([#11](https://github.com/kexa-io/kxn/issues/11)) ([ec8d54a](https://github.com/kexa-io/kxn/commit/ec8d54ae144f8dfe62653fb291c6c7c9ec37ef34))
* add HTML output format with dark theme report ([2526d44](https://github.com/kexa-io/kxn/commit/2526d44e72048a48b5faba120314568b6dd267cc))
* add install.sh for private repo distribution ([372a30e](https://github.com/kexa-io/kxn/commit/372a30e2e97f4d850117f86a2c2b95a1d8b0c254))
* add K8s metrics, logs, jobs, HPA + fix scan exit flush ([b5de51f](https://github.com/kexa-io/kxn/commit/b5de51f1a034ab4ddcf6cead7dc900c7f2bcb373))
* add Kubernetes and Helm profiles, fix msgpack DynamicPseudoType decoding ([715e7bf](https://github.com/kexa-io/kxn/commit/715e7bf61c427c7d44177db0801fa611c9a71207))
* add monitoring, cloud providers, save backends, init, watch webhooks ([6bd2ac9](https://github.com/kexa-io/kxn/commit/6bd2ac99bd837b1bd3392d7c23d531ae4ae66d5e))
* add monitoring, cloud providers, save backends, init, watch webhooks ([#1](https://github.com/kexa-io/kxn/issues/1)) ([729fb93](https://github.com/kexa-io/kxn/commit/729fb93b68d18e7078fbd6549356f0b168e67fbf))
* add native GitHub provider with 8 resource types ([260e74b](https://github.com/kexa-io/kxn/commit/260e74b6cd2ae418a367ff56109ba94afb26682f))
* add oracle:// URI support in parse_target_uri and fix MONGODB_URI ([4aa75fc](https://github.com/kexa-io/kxn/commit/4aa75fcf6481f38465517ceb3b60e6379cdfc804))
* add output formats — json, csv, toml, minimal (colorized) ([775ea58](https://github.com/kexa-io/kxn/commit/775ea581070d29438be7e0b60fd97452cafe9368))
* add provider profiles for AWS, Azure, GCP, GitHub, Cloudflare, Datadog ([0677d1d](https://github.com/kexa-io/kxn/commit/0677d1ddbbdcca8e91e8082ca19e6a9bc513dd8c))
* add provider profiles for O365 and Google Workspace ([3e7d7a5](https://github.com/kexa-io/kxn/commit/3e7d7a544ffb8ff61f6302ffcff0eacb386b6362))
* add Proxmox support, SSH packages, fix NOT_ANY condition ([#7](https://github.com/kexa-io/kxn/issues/7)) ([3dd4e3a](https://github.com/kexa-io/kxn/commit/3dd4e3af27ccd99e09ba2ee72253c5e5c43dd374))
* add README.md and monitor unit tests (19 tests) ([70129fa](https://github.com/kexa-io/kxn/commit/70129fac7d87f455bbf25e78e43f68b5e6627b0e))
* add SARIF output format for GitHub Security integration ([#14](https://github.com/kexa-io/kxn/issues/14)) ([e93f331](https://github.com/kexa-io/kxn/commit/e93f3318c58479eb6b598b3d115481e052a1c04c))
* add Splunk On-Call, Zendesk, and Kafka alert backends ([934bfb3](https://github.com/kexa-io/kxn/commit/934bfb38e0c7fcfdebe4be40f2b7c5084b6f3b29))
* add URI-based quick scan and monitoring daemon ([6f6a5ba](https://github.com/kexa-io/kxn/commit/6f6a5baf51c0860d46737027630a2520a001a3b5))
* add Vault profile (4 types: auth_backends, namespaces, kv_secrets, pki_issuers) ([2a10a0a](https://github.com/kexa-io/kxn/commit/2a10a0ac22173ccb75c07270b855ace85723e8bf))
* add webhook server for reactive compliance (kxn serve --webhook) ([a0a4609](https://github.com/kexa-io/kxn/commit/a0a46094b49fb3d71647e6db15646b8347881832))
* add Windows x86_64 build target ([8bf74b7](https://github.com/kexa-io/kxn/commit/8bf74b727195f5c0fe9844ab991f06e076a19a27))
* add Windows x86_64 build target ([526eb6b](https://github.com/kexa-io/kxn/commit/526eb6b750769063ff5711ee74a9e2ab35db98f9))
* agent tools integration — 9 agents + tool schema export ([91f9df0](https://github.com/kexa-io/kxn/commit/91f9df03277e48ce9e5f40e2acde29b01adf3506))
* colorized remediate output + scanning spinner ([413b8ba](https://github.com/kexa-io/kxn/commit/413b8ba801d86e5ac0b9ac34f5b3aa6edf4993d9))
* CVE detection + output formats ([a46aaa6](https://github.com/kexa-io/kxn/commit/a46aaa68b8716769b096be4c3954cb04b41eea34))
* CVE detection on SSH packages via local SQLite DB ([48d4536](https://github.com/kexa-io/kxn/commit/48d45360173b743c1f91e24362a5526beb312f3e))
* DBA administration mode for PostgreSQL, MySQL, Oracle, MongoDB ([08c260e](https://github.com/kexa-io/kxn/commit/08c260e5fc003606c81537be06b749e45e1d4571))
* enrich profiles with comprehensive data sources from agent research ([0857d9a](https://github.com/kexa-io/kxn/commit/0857d9af0281bd1ac31b96ee1b92d5a7ec36434c))
* expand Kubernetes native provider with 9 new resource types + CIS rules ([#13](https://github.com/kexa-io/kxn/issues/13)) ([b2f4136](https://github.com/kexa-io/kxn/commit/b2f413631d1efa593c12ab9d3892b176ef15d33b))
* **github:** expand native provider to 25 resource types ([408bfdc](https://github.com/kexa-io/kxn/commit/408bfdce94ed051e1c5715a19cdc44d84f08dc37))
* kxn MVP - rules engine, providers, CLI, MCP server ([f711952](https://github.com/kexa-io/kxn/commit/f71195282a04669e219a5d63884cdbbbe464fb34))
* kxn_remediate MCP tool, multi-client init, URI credential redaction ([6ab5157](https://github.com/kexa-io/kxn/commit/6ab5157710c86e9d62c71b3e0ad87c24628722b4))
* kxn.toml config with mandatory/optional rule sets ([4badd1e](https://github.com/kexa-io/kxn/commit/4badd1eff55ac59285be94bd3aed82e3f0a2d798))
* kxn.toml config with secret interpolation, list-targets, MCP integration ([832fcd9](https://github.com/kexa-io/kxn/commit/832fcd9a66fbc9f68e318e270a5bdec162fdcf95))
* MCP scan with target parameter — auto gather + filter rules from kxn.toml ([becc429](https://github.com/kexa-io/kxn/commit/becc4295b791b8cad619267035cc494d5140f1bc))
* **mcp:** expose all 26 Kubernetes resource types in tool discovery ([377c754](https://github.com/kexa-io/kxn/commit/377c754ea75410da810071bc47f55d7fdabb4ea4))
* parse X.509 certificates in HTTP provider (subject, issuer, days_remaining, SANs) ([1ee1faf](https://github.com/kexa-io/kxn/commit/1ee1faf97da82a278994dc2cbd884a4357c28b5e))
* rule filtering with tags, include/exclude globs, and min-level ([42b290a](https://github.com/kexa-io/kxn/commit/42b290aa5874f4e5dae75e809581e89d462fd41e))
* S3-compatible save backends, Oracle provider fixes, 56 Oracle rules ([e7afad5](https://github.com/kexa-io/kxn/commit/e7afad522377bbfd1b4aa47b4bfc7dca8976f92b))
* table-formatted output for scan and remediate ([a858320](https://github.com/kexa-io/kxn/commit/a858320b9a9ce843313e019a4fc23a90495f9091))
* table-formatted output for scan and remediate ([0a0905d](https://github.com/kexa-io/kxn/commit/0a0905dcdbd64e645bfa48bdab052e720db30df7))
* wrap webhook payloads for Discord and Slack compatibility ([cd29f7f](https://github.com/kexa-io/kxn/commit/cd29f7fa355bd1e5660ec0c22d84b9c7e24445e5))


### Bug Fixes

* 2 remaining P1 — shared HTTP client + gather_all error logging ([1c3fb88](https://github.com/kexa-io/kxn/commit/1c3fb88913487717270bfb7255cbb8cb9397f7f8))
* 3 red-team findings — timing attack, bounded caches, integer overflow ([23beef6](https://github.com/kexa-io/kxn/commit/23beef6d71f0b9215732bbb3a4f0b362543d326a))
* 4 P0 fixes — input validation + unwrap removal ([deee1ff](https://github.com/kexa-io/kxn/commit/deee1ff076a617c455a6e0f99273c8e2776f970a))
* 4 P0 security and UX fixes ([17b98f2](https://github.com/kexa-io/kxn/commit/17b98f26549b24853c111e858ed76cd41bf3745f))
* 7 P1 — K8s TLS, regex cache, webhook rules cache, NVD retry, signals ([8c670e6](https://github.com/kexa-io/kxn/commit/8c670e6f1bcc81737338555346d595101e937d87))
* 7 P1 fixes — security, performance, reliability ([bc08b67](https://github.com/kexa-io/kxn/commit/bc08b673f64e24e7c041152dc55d902e115b0707))
* 8 P0 security and performance fixes (round 3) ([547b886](https://github.com/kexa-io/kxn/commit/547b886c2f04c14db611b84be86793231a8d5d2d))
* add missing apply_to field in test helper ([6a49f62](https://github.com/kexa-io/kxn/commit/6a49f6215ca4dc32d8ac6904bdc0c4f7343b1d71))
* auto-detect data sources and support --resource-type all for Terraform providers ([#10](https://github.com/kexa-io/kxn/issues/10)) ([66c294c](https://github.com/kexa-io/kxn/commit/66c294c79729254f7ec86bd9b4f4c7c4958ef122))
* auto-detect SSH key from ~/.ssh when no password in URI ([adc49d8](https://github.com/kexa-io/kxn/commit/adc49d8ab6c433b1eb6c749d02bd6c42153c38e7))
* check/scan use rule.object to extract resources + type coercion ([ab019a7](https://github.com/kexa-io/kxn/commit/ab019a7d89fefa53aa278c5a3ce84b36f50e5ca2))
* **ci:** add protobuf-compiler to cross-build for ARM64 ([72c873f](https://github.com/kexa-io/kxn/commit/72c873f7e8d1cace8116014c2cb00caa86d83ede))
* **ci:** install protoc v28 for cross-build (proto3 optional support) ([4c0c6ce](https://github.com/kexa-io/kxn/commit/4c0c6ce5e2b1823c496692e2176a6b10c1f5f135))
* clippy ptr_arg in monitor.rs ([b9b9ff5](https://github.com/kexa-io/kxn/commit/b9b9ff57be2b2ef196052d8d60e3b1de192fdff1))
* clippy single_match in pod_logs gatherer ([3962949](https://github.com/kexa-io/kxn/commit/396294946d29e78c21001b1e88fa9c4529400893))
* clippy trim_split_whitespace and collapsible_str_replace in ssh.rs ([c8c8d9e](https://github.com/kexa-io/kxn/commit/c8c8d9ec91d1ba2ed261730da7e5d09f72a32e0c))
* config simplification, MCP tools update, SSH provider improvements ([23cdc0e](https://github.com/kexa-io/kxn/commit/23cdc0ebd56e36c1d50e9098c58800680582cdb3))
* configure release-please for Cargo workspace ([#2](https://github.com/kexa-io/kxn/issues/2)) ([cc21ed8](https://github.com/kexa-io/kxn/commit/cc21ed89b21ffabeecd22aff199c0fdf8b6ebb0f))
* CVE lookup — support wildcard vendor + show vulnerable packages ([9329b0e](https://github.com/kexa-io/kxn/commit/9329b0eb28aacbc9d18cd720fe525a7861cc4398))
* gate UnixStream and service_fn imports behind #[cfg(unix)] for Windows build ([0e318d9](https://github.com/kexa-io/kxn/commit/0e318d91411efb320a738ac6f350e9968ea3b10d))
* host binaries on public homebrew-tap releases ([9a0554a](https://github.com/kexa-io/kxn/commit/9a0554a3bf7bb1dfb8d814f96d757f62c2784d50))
* HTTP gather returns clear errors instead of null values ([#15](https://github.com/kexa-io/kxn/issues/15)) ([7939ce7](https://github.com/kexa-io/kxn/commit/7939ce7ba8d4d9c121f446162f6d01361f063fda))
* last 2 P1 — shared HTTP client + gather error logging ([8a803cc](https://github.com/kexa-io/kxn/commit/8a803cc30aeb5b3c4a94869ba8239ca1325684f7))
* P0 round 2 — input validation + panic prevention ([4861e8f](https://github.com/kexa-io/kxn/commit/4861e8f6744d53265d2b5cad934e2b99d30b13e6))
* P0 round 3 — zip/tar traversal, webhook auth, TF timeout, DB transactions ([9b8efc5](https://github.com/kexa-io/kxn/commit/9b8efc56cc4e4fed4aff4cfbf239495a89221c5f))
* P0 security — TLS, SSH host key, SQL injection, UX ([b5276f4](https://github.com/kexa-io/kxn/commit/b5276f44c70f6684ace52f6a8d520ab1648a48e3))
* red-team — timing attack, bounded caches, integer overflow ([3641759](https://github.com/kexa-io/kxn/commit/36417599290293841ca8a1bf736d658385543e1a))
* release workflow cross-compilation and macos runner ([55f983e](https://github.com/kexa-io/kxn/commit/55f983eaae47186a5ee820f09688dad7c9f3503e))
* release-please tag format ([d648a40](https://github.com/kexa-io/kxn/commit/d648a407d3eedcc2b40d7b6dd6d9fd94c7b2e012))
* release-please tag format — remove component prefix, handle kxn-v prefix in version ([47d9124](https://github.com/kexa-io/kxn/commit/47d91243dc5eceb67c10026714184ad6883ba6fd))
* remediate accepts numbers (--rule 1 --rule 3) in addition to rule names ([1d2a855](https://github.com/kexa-io/kxn/commit/1d2a8559e4636f543d5ab495b6a1368a7c944d9d))
* remove aarch64-linux target from release (needs cross toolchain) ([5d49f34](https://github.com/kexa-io/kxn/commit/5d49f348619803879e62651217e95b8d5fe2bc71))
* rename watch config field to avoid clap global arg conflict ([ab14fe3](https://github.com/kexa-io/kxn/commit/ab14fe33c18cdad3db9cd867e0fcf4286a04a5d2))
* replace remaining 5 reqwest::Client::new() with shared_client() ([ec283d9](https://github.com/kexa-io/kxn/commit/ec283d9d9aa2a89ece5c18dc0668aa63e8938a5f))
* resolve ${ENV} vars in MCP server and move secrets out of kxn.toml ([cb05333](https://github.com/kexa-io/kxn/commit/cb05333028d4a360a150f89cf0ead505c4cf7c77))
* resolve all clippy warnings for CI ([a46b32f](https://github.com/kexa-io/kxn/commit/a46b32faf7a96b0c658b85adc11c3327dba9aac7))
* resolve clap conflict between global --config and watch --config ([94a02c2](https://github.com/kexa-io/kxn/commit/94a02c270030677c070c52acb7b7cbf17d68ab61))
* resolve clippy warnings breaking CI ([#8](https://github.com/kexa-io/kxn/issues/8)) ([2130e4a](https://github.com/kexa-io/kxn/commit/2130e4a167852dda1383da53d9352235da167923))
* tolerant TOML parsing and flexible ComplianceRef fields for MCP scan ([7f07f5c](https://github.com/kexa-io/kxn/commit/7f07f5c49e35ab255b2bc3efef499c94d88a7cc8))
* try sudo sshd -T first for effective sshd config ([d4bfa26](https://github.com/kexa-io/kxn/commit/d4bfa268e2bc366a46d14f8cdfb9c6804b2d9698))
* use GitHubPrivateRepositoryReleaseDownloadStrategy for homebrew ([4c8c6bf](https://github.com/kexa-io/kxn/commit/4c8c6bf7cd095f36803256b08d8a17f8883a3874))
* use MONGODB_URI instead of MONGO_URI in parse_target_uri ([6badcb9](https://github.com/kexa-io/kxn/commit/6badcb93bc57a446d5a48c5686d4568f0fd9a011))
* use simple release-type for Cargo workspace compatibility ([#3](https://github.com/kexa-io/kxn/issues/3)) ([e8e432f](https://github.com/kexa-io/kxn/commit/e8e432fdbf42510ea5aefb3c24b71369d8e07a6b))


### Performance Improvements

* fix 3 P1 performance issues ([8a520b0](https://github.com/kexa-io/kxn/commit/8a520b0197871c4a3f78d879a6f715191e47e4db))
* MySQL regex cache, glob cache, CVE JOIN query ([dea3ee7](https://github.com/kexa-io/kxn/commit/dea3ee78d611dc0d4d1aed7d92a199aaba88e479))

## [0.28.0](https://github.com/kexa-io/kxn/compare/kxn-v0.27.2...kxn-v0.28.0) (2026-04-03)


### Features

* add --json flag to scan command ([#5](https://github.com/kexa-io/kxn/issues/5)) ([2f9744f](https://github.com/kexa-io/kxn/commit/2f9744f9fb61c70d756df6a9beeaa1e121becbcf))
* add --save flag with URI-based save backends ([#21](https://github.com/kexa-io/kxn/issues/21)) ([ca86277](https://github.com/kexa-io/kxn/commit/ca862775fe563e475ca8abd074962e7f7d5a9659))
* add 7 event-driven save backends (Kafka, Event Hubs, SNS, Pub/Sub, Redis, Splunk HEC, InfluxDB) ([d25e14d](https://github.com/kexa-io/kxn/commit/d25e14d15a9786a329c5a3457d9dd8a2d68814c3))
* add 8 alert backends (email, SMS, Teams, Jira, PagerDuty, Opsgenie, ServiceNow, Linear) ([#22](https://github.com/kexa-io/kxn/issues/22)) ([4ab5380](https://github.com/kexa-io/kxn/commit/4ab5380ccc7f56df535f6914aa2da49aedaf2f5d))
* add 885 compliance rules, gRPC provider, and multi-framework mapping ([7d34e50](https://github.com/kexa-io/kxn/commit/7d34e50a22ffd2eaaae7857467fe0c29439362db))
* add apply_to filter on rules to target specific resources by name ([#23](https://github.com/kexa-io/kxn/issues/23)) ([52a424c](https://github.com/kexa-io/kxn/commit/52a424c7251bb77635b6cae7277de0e36506c9e4))
* add CIS rules for AWS/Azure/GCP/GitHub + enhance MCP scan ([8eff94c](https://github.com/kexa-io/kxn/commit/8eff94cfa85294fef4438cd5774b494a662e63f7))
* add CLI remediate command ([f23de9f](https://github.com/kexa-io/kxn/commit/f23de9f4b34a27de3fb1c3e26cb6b2cf93f45a09))
* add compliance framework mapping and remediation actions ([#11](https://github.com/kexa-io/kxn/issues/11)) ([ec8d54a](https://github.com/kexa-io/kxn/commit/ec8d54ae144f8dfe62653fb291c6c7c9ec37ef34))
* add HTML output format with dark theme report ([2526d44](https://github.com/kexa-io/kxn/commit/2526d44e72048a48b5faba120314568b6dd267cc))
* add install.sh for private repo distribution ([372a30e](https://github.com/kexa-io/kxn/commit/372a30e2e97f4d850117f86a2c2b95a1d8b0c254))
* add K8s metrics, logs, jobs, HPA + fix scan exit flush ([b5de51f](https://github.com/kexa-io/kxn/commit/b5de51f1a034ab4ddcf6cead7dc900c7f2bcb373))
* add Kubernetes and Helm profiles, fix msgpack DynamicPseudoType decoding ([715e7bf](https://github.com/kexa-io/kxn/commit/715e7bf61c427c7d44177db0801fa611c9a71207))
* add monitoring, cloud providers, save backends, init, watch webhooks ([6bd2ac9](https://github.com/kexa-io/kxn/commit/6bd2ac99bd837b1bd3392d7c23d531ae4ae66d5e))
* add monitoring, cloud providers, save backends, init, watch webhooks ([#1](https://github.com/kexa-io/kxn/issues/1)) ([729fb93](https://github.com/kexa-io/kxn/commit/729fb93b68d18e7078fbd6549356f0b168e67fbf))
* add native GitHub provider with 8 resource types ([260e74b](https://github.com/kexa-io/kxn/commit/260e74b6cd2ae418a367ff56109ba94afb26682f))
* add oracle:// URI support in parse_target_uri and fix MONGODB_URI ([4aa75fc](https://github.com/kexa-io/kxn/commit/4aa75fcf6481f38465517ceb3b60e6379cdfc804))
* add output formats — json, csv, toml, minimal (colorized) ([775ea58](https://github.com/kexa-io/kxn/commit/775ea581070d29438be7e0b60fd97452cafe9368))
* add provider profiles for AWS, Azure, GCP, GitHub, Cloudflare, Datadog ([0677d1d](https://github.com/kexa-io/kxn/commit/0677d1ddbbdcca8e91e8082ca19e6a9bc513dd8c))
* add provider profiles for O365 and Google Workspace ([3e7d7a5](https://github.com/kexa-io/kxn/commit/3e7d7a544ffb8ff61f6302ffcff0eacb386b6362))
* add Proxmox support, SSH packages, fix NOT_ANY condition ([#7](https://github.com/kexa-io/kxn/issues/7)) ([3dd4e3a](https://github.com/kexa-io/kxn/commit/3dd4e3af27ccd99e09ba2ee72253c5e5c43dd374))
* add README.md and monitor unit tests (19 tests) ([70129fa](https://github.com/kexa-io/kxn/commit/70129fac7d87f455bbf25e78e43f68b5e6627b0e))
* add SARIF output format for GitHub Security integration ([#14](https://github.com/kexa-io/kxn/issues/14)) ([e93f331](https://github.com/kexa-io/kxn/commit/e93f3318c58479eb6b598b3d115481e052a1c04c))
* add Splunk On-Call, Zendesk, and Kafka alert backends ([934bfb3](https://github.com/kexa-io/kxn/commit/934bfb38e0c7fcfdebe4be40f2b7c5084b6f3b29))
* add URI-based quick scan and monitoring daemon ([6f6a5ba](https://github.com/kexa-io/kxn/commit/6f6a5baf51c0860d46737027630a2520a001a3b5))
* add Vault profile (4 types: auth_backends, namespaces, kv_secrets, pki_issuers) ([2a10a0a](https://github.com/kexa-io/kxn/commit/2a10a0ac22173ccb75c07270b855ace85723e8bf))
* add webhook server for reactive compliance (kxn serve --webhook) ([a0a4609](https://github.com/kexa-io/kxn/commit/a0a46094b49fb3d71647e6db15646b8347881832))
* add Windows x86_64 build target ([8bf74b7](https://github.com/kexa-io/kxn/commit/8bf74b727195f5c0fe9844ab991f06e076a19a27))
* add Windows x86_64 build target ([526eb6b](https://github.com/kexa-io/kxn/commit/526eb6b750769063ff5711ee74a9e2ab35db98f9))
* agent tools integration — 9 agents + tool schema export ([91f9df0](https://github.com/kexa-io/kxn/commit/91f9df03277e48ce9e5f40e2acde29b01adf3506))
* colorized remediate output + scanning spinner ([413b8ba](https://github.com/kexa-io/kxn/commit/413b8ba801d86e5ac0b9ac34f5b3aa6edf4993d9))
* CVE detection + output formats ([a46aaa6](https://github.com/kexa-io/kxn/commit/a46aaa68b8716769b096be4c3954cb04b41eea34))
* CVE detection on SSH packages via local SQLite DB ([48d4536](https://github.com/kexa-io/kxn/commit/48d45360173b743c1f91e24362a5526beb312f3e))
* DBA administration mode for PostgreSQL, MySQL, Oracle, MongoDB ([08c260e](https://github.com/kexa-io/kxn/commit/08c260e5fc003606c81537be06b749e45e1d4571))
* enrich profiles with comprehensive data sources from agent research ([0857d9a](https://github.com/kexa-io/kxn/commit/0857d9af0281bd1ac31b96ee1b92d5a7ec36434c))
* expand Kubernetes native provider with 9 new resource types + CIS rules ([#13](https://github.com/kexa-io/kxn/issues/13)) ([b2f4136](https://github.com/kexa-io/kxn/commit/b2f413631d1efa593c12ab9d3892b176ef15d33b))
* **github:** expand native provider to 25 resource types ([408bfdc](https://github.com/kexa-io/kxn/commit/408bfdce94ed051e1c5715a19cdc44d84f08dc37))
* kxn MVP - rules engine, providers, CLI, MCP server ([f711952](https://github.com/kexa-io/kxn/commit/f71195282a04669e219a5d63884cdbbbe464fb34))
* kxn_remediate MCP tool, multi-client init, URI credential redaction ([6ab5157](https://github.com/kexa-io/kxn/commit/6ab5157710c86e9d62c71b3e0ad87c24628722b4))
* kxn.toml config with mandatory/optional rule sets ([4badd1e](https://github.com/kexa-io/kxn/commit/4badd1eff55ac59285be94bd3aed82e3f0a2d798))
* kxn.toml config with secret interpolation, list-targets, MCP integration ([832fcd9](https://github.com/kexa-io/kxn/commit/832fcd9a66fbc9f68e318e270a5bdec162fdcf95))
* MCP scan with target parameter — auto gather + filter rules from kxn.toml ([becc429](https://github.com/kexa-io/kxn/commit/becc4295b791b8cad619267035cc494d5140f1bc))
* **mcp:** expose all 26 Kubernetes resource types in tool discovery ([377c754](https://github.com/kexa-io/kxn/commit/377c754ea75410da810071bc47f55d7fdabb4ea4))
* parse X.509 certificates in HTTP provider (subject, issuer, days_remaining, SANs) ([1ee1faf](https://github.com/kexa-io/kxn/commit/1ee1faf97da82a278994dc2cbd884a4357c28b5e))
* rule filtering with tags, include/exclude globs, and min-level ([42b290a](https://github.com/kexa-io/kxn/commit/42b290aa5874f4e5dae75e809581e89d462fd41e))
* S3-compatible save backends, Oracle provider fixes, 56 Oracle rules ([e7afad5](https://github.com/kexa-io/kxn/commit/e7afad522377bbfd1b4aa47b4bfc7dca8976f92b))
* table-formatted output for scan and remediate ([a858320](https://github.com/kexa-io/kxn/commit/a858320b9a9ce843313e019a4fc23a90495f9091))
* table-formatted output for scan and remediate ([0a0905d](https://github.com/kexa-io/kxn/commit/0a0905dcdbd64e645bfa48bdab052e720db30df7))
* wrap webhook payloads for Discord and Slack compatibility ([cd29f7f](https://github.com/kexa-io/kxn/commit/cd29f7fa355bd1e5660ec0c22d84b9c7e24445e5))


### Bug Fixes

* 2 remaining P1 — shared HTTP client + gather_all error logging ([1c3fb88](https://github.com/kexa-io/kxn/commit/1c3fb88913487717270bfb7255cbb8cb9397f7f8))
* 3 red-team findings — timing attack, bounded caches, integer overflow ([23beef6](https://github.com/kexa-io/kxn/commit/23beef6d71f0b9215732bbb3a4f0b362543d326a))
* 4 P0 fixes — input validation + unwrap removal ([deee1ff](https://github.com/kexa-io/kxn/commit/deee1ff076a617c455a6e0f99273c8e2776f970a))
* 4 P0 security and UX fixes ([17b98f2](https://github.com/kexa-io/kxn/commit/17b98f26549b24853c111e858ed76cd41bf3745f))
* 7 P1 — K8s TLS, regex cache, webhook rules cache, NVD retry, signals ([8c670e6](https://github.com/kexa-io/kxn/commit/8c670e6f1bcc81737338555346d595101e937d87))
* 7 P1 fixes — security, performance, reliability ([bc08b67](https://github.com/kexa-io/kxn/commit/bc08b673f64e24e7c041152dc55d902e115b0707))
* 8 P0 security and performance fixes (round 3) ([547b886](https://github.com/kexa-io/kxn/commit/547b886c2f04c14db611b84be86793231a8d5d2d))
* add missing apply_to field in test helper ([6a49f62](https://github.com/kexa-io/kxn/commit/6a49f6215ca4dc32d8ac6904bdc0c4f7343b1d71))
* auto-detect data sources and support --resource-type all for Terraform providers ([#10](https://github.com/kexa-io/kxn/issues/10)) ([66c294c](https://github.com/kexa-io/kxn/commit/66c294c79729254f7ec86bd9b4f4c7c4958ef122))
* auto-detect SSH key from ~/.ssh when no password in URI ([adc49d8](https://github.com/kexa-io/kxn/commit/adc49d8ab6c433b1eb6c749d02bd6c42153c38e7))
* check/scan use rule.object to extract resources + type coercion ([ab019a7](https://github.com/kexa-io/kxn/commit/ab019a7d89fefa53aa278c5a3ce84b36f50e5ca2))
* **ci:** add protobuf-compiler to cross-build for ARM64 ([72c873f](https://github.com/kexa-io/kxn/commit/72c873f7e8d1cace8116014c2cb00caa86d83ede))
* **ci:** install protoc v28 for cross-build (proto3 optional support) ([4c0c6ce](https://github.com/kexa-io/kxn/commit/4c0c6ce5e2b1823c496692e2176a6b10c1f5f135))
* clippy ptr_arg in monitor.rs ([b9b9ff5](https://github.com/kexa-io/kxn/commit/b9b9ff57be2b2ef196052d8d60e3b1de192fdff1))
* clippy single_match in pod_logs gatherer ([3962949](https://github.com/kexa-io/kxn/commit/396294946d29e78c21001b1e88fa9c4529400893))
* clippy trim_split_whitespace and collapsible_str_replace in ssh.rs ([c8c8d9e](https://github.com/kexa-io/kxn/commit/c8c8d9ec91d1ba2ed261730da7e5d09f72a32e0c))
* config simplification, MCP tools update, SSH provider improvements ([23cdc0e](https://github.com/kexa-io/kxn/commit/23cdc0ebd56e36c1d50e9098c58800680582cdb3))
* configure release-please for Cargo workspace ([#2](https://github.com/kexa-io/kxn/issues/2)) ([cc21ed8](https://github.com/kexa-io/kxn/commit/cc21ed89b21ffabeecd22aff199c0fdf8b6ebb0f))
* CVE lookup — support wildcard vendor + show vulnerable packages ([9329b0e](https://github.com/kexa-io/kxn/commit/9329b0eb28aacbc9d18cd720fe525a7861cc4398))
* gate UnixStream and service_fn imports behind #[cfg(unix)] for Windows build ([0e318d9](https://github.com/kexa-io/kxn/commit/0e318d91411efb320a738ac6f350e9968ea3b10d))
* host binaries on public homebrew-tap releases ([9a0554a](https://github.com/kexa-io/kxn/commit/9a0554a3bf7bb1dfb8d814f96d757f62c2784d50))
* HTTP gather returns clear errors instead of null values ([#15](https://github.com/kexa-io/kxn/issues/15)) ([7939ce7](https://github.com/kexa-io/kxn/commit/7939ce7ba8d4d9c121f446162f6d01361f063fda))
* last 2 P1 — shared HTTP client + gather error logging ([8a803cc](https://github.com/kexa-io/kxn/commit/8a803cc30aeb5b3c4a94869ba8239ca1325684f7))
* P0 round 2 — input validation + panic prevention ([4861e8f](https://github.com/kexa-io/kxn/commit/4861e8f6744d53265d2b5cad934e2b99d30b13e6))
* P0 round 3 — zip/tar traversal, webhook auth, TF timeout, DB transactions ([9b8efc5](https://github.com/kexa-io/kxn/commit/9b8efc56cc4e4fed4aff4cfbf239495a89221c5f))
* P0 security — TLS, SSH host key, SQL injection, UX ([b5276f4](https://github.com/kexa-io/kxn/commit/b5276f44c70f6684ace52f6a8d520ab1648a48e3))
* red-team — timing attack, bounded caches, integer overflow ([3641759](https://github.com/kexa-io/kxn/commit/36417599290293841ca8a1bf736d658385543e1a))
* release workflow cross-compilation and macos runner ([55f983e](https://github.com/kexa-io/kxn/commit/55f983eaae47186a5ee820f09688dad7c9f3503e))
* remediate accepts numbers (--rule 1 --rule 3) in addition to rule names ([1d2a855](https://github.com/kexa-io/kxn/commit/1d2a8559e4636f543d5ab495b6a1368a7c944d9d))
* remove aarch64-linux target from release (needs cross toolchain) ([5d49f34](https://github.com/kexa-io/kxn/commit/5d49f348619803879e62651217e95b8d5fe2bc71))
* rename watch config field to avoid clap global arg conflict ([ab14fe3](https://github.com/kexa-io/kxn/commit/ab14fe33c18cdad3db9cd867e0fcf4286a04a5d2))
* replace remaining 5 reqwest::Client::new() with shared_client() ([ec283d9](https://github.com/kexa-io/kxn/commit/ec283d9d9aa2a89ece5c18dc0668aa63e8938a5f))
* resolve ${ENV} vars in MCP server and move secrets out of kxn.toml ([cb05333](https://github.com/kexa-io/kxn/commit/cb05333028d4a360a150f89cf0ead505c4cf7c77))
* resolve all clippy warnings for CI ([a46b32f](https://github.com/kexa-io/kxn/commit/a46b32faf7a96b0c658b85adc11c3327dba9aac7))
* resolve clap conflict between global --config and watch --config ([94a02c2](https://github.com/kexa-io/kxn/commit/94a02c270030677c070c52acb7b7cbf17d68ab61))
* resolve clippy warnings breaking CI ([#8](https://github.com/kexa-io/kxn/issues/8)) ([2130e4a](https://github.com/kexa-io/kxn/commit/2130e4a167852dda1383da53d9352235da167923))
* tolerant TOML parsing and flexible ComplianceRef fields for MCP scan ([7f07f5c](https://github.com/kexa-io/kxn/commit/7f07f5c49e35ab255b2bc3efef499c94d88a7cc8))
* try sudo sshd -T first for effective sshd config ([d4bfa26](https://github.com/kexa-io/kxn/commit/d4bfa268e2bc366a46d14f8cdfb9c6804b2d9698))
* use GitHubPrivateRepositoryReleaseDownloadStrategy for homebrew ([4c8c6bf](https://github.com/kexa-io/kxn/commit/4c8c6bf7cd095f36803256b08d8a17f8883a3874))
* use MONGODB_URI instead of MONGO_URI in parse_target_uri ([6badcb9](https://github.com/kexa-io/kxn/commit/6badcb93bc57a446d5a48c5686d4568f0fd9a011))
* use simple release-type for Cargo workspace compatibility ([#3](https://github.com/kexa-io/kxn/issues/3)) ([e8e432f](https://github.com/kexa-io/kxn/commit/e8e432fdbf42510ea5aefb3c24b71369d8e07a6b))


### Performance Improvements

* fix 3 P1 performance issues ([8a520b0](https://github.com/kexa-io/kxn/commit/8a520b0197871c4a3f78d879a6f715191e47e4db))
* MySQL regex cache, glob cache, CVE JOIN query ([dea3ee7](https://github.com/kexa-io/kxn/commit/dea3ee78d611dc0d4d1aed7d92a199aaba88e479))

## [0.16.0](https://github.com/kexa-io/kxn/compare/v0.15.0...v0.16.0) (2026-03-10)


### Features

* **remediation**: kxn_remediate MCP tool with 2-step workflow (list violations, then apply selected fixes)
* **remediation**: shell command batching — single service restart instead of one per rule
* **remediation**: SQL remediation support (ALTER SYSTEM SET for PostgreSQL, SET GLOBAL for MySQL)
* **remediation**: 200+ remediation actions across 15+ rule files (SSH, PostgreSQL, MySQL, Oracle, Linux, Kubernetes, Nginx, Apache, Docker, MongoDB)
* **init**: multi-client MCP setup — support for Claude Desktop, Claude Code, Gemini CLI, Cursor, Windsurf, OpenCode, Codex
* **init**: `kxn init --client gemini` to configure a specific AI client
* **security**: redact URI credentials (user:password) in kxn_list_targets and scan output
* **rules**: all 27 ssh-cis rules now have shell remediations (idempotent sed+echo pattern)
* **rules**: monitoring rules with remediations for NTP, zombies, swap, OOM


### Bug Fixes

* **security**: `redact()` now masks passwords in URIs (postgresql://user:pass@host → postgresql://***:***@host)
* **ssh**: remediation no longer breaks SSH by doing multiple service restarts — batched into one
* **remediation**: non-exhaustive pattern match on RemediationAction::Sql variant

## [0.8.0](https://github.com/kexa-io/kxn/compare/kxn-v0.7.0...kxn-v0.8.0) (2026-03-06)


### Features

* add URI-based quick scan and monitoring daemon ([6f6a5ba](https://github.com/kexa-io/kxn/commit/6f6a5baf51c0860d46737027630a2520a001a3b5))


### Bug Fixes

* clippy ptr_arg in monitor.rs ([b9b9ff5](https://github.com/kexa-io/kxn/commit/b9b9ff57be2b2ef196052d8d60e3b1de192fdff1))
* clippy trim_split_whitespace and collapsible_str_replace in ssh.rs ([c8c8d9e](https://github.com/kexa-io/kxn/commit/c8c8d9ec91d1ba2ed261730da7e5d09f72a32e0c))

## [0.7.0](https://github.com/kexa-io/kxn/compare/kxn-v0.6.1...kxn-v0.7.0) (2026-03-06)


### Features

* add 885 compliance rules, gRPC provider, and multi-framework mapping ([7d34e50](https://github.com/kexa-io/kxn/commit/7d34e50a22ffd2eaaae7857467fe0c29439362db))

## [0.6.1](https://github.com/kexa-io/kxn/compare/kxn-v0.6.0...kxn-v0.6.1) (2026-03-06)


### Bug Fixes

* HTTP gather returns clear errors instead of null values ([#15](https://github.com/kexa-io/kxn/issues/15)) ([7939ce7](https://github.com/kexa-io/kxn/commit/7939ce7ba8d4d9c121f446162f6d01361f063fda))

## [0.6.0](https://github.com/kexa-io/kxn/compare/kxn-v0.5.0...kxn-v0.6.0) (2026-03-06)


### Features

* add native GitHub provider with 8 resource types ([260e74b](https://github.com/kexa-io/kxn/commit/260e74b6cd2ae418a367ff56109ba94afb26682f))
* **github:** expand native provider to 25 resource types ([408bfdc](https://github.com/kexa-io/kxn/commit/408bfdce94ed051e1c5715a19cdc44d84f08dc37))
* **mcp:** expose all 26 Kubernetes resource types in tool discovery ([377c754](https://github.com/kexa-io/kxn/commit/377c754ea75410da810071bc47f55d7fdabb4ea4))

## [0.5.0](https://github.com/kexa-io/kxn/compare/kxn-v0.4.0...kxn-v0.5.0) (2026-03-06)


### Features

* add K8s metrics, logs, jobs, HPA + fix scan exit flush ([b5de51f](https://github.com/kexa-io/kxn/commit/b5de51f1a034ab4ddcf6cead7dc900c7f2bcb373))


### Bug Fixes

* clippy single_match in pod_logs gatherer ([3962949](https://github.com/kexa-io/kxn/commit/396294946d29e78c21001b1e88fa9c4529400893))

## [0.4.0](https://github.com/kexa-io/kxn/compare/kxn-v0.3.1...kxn-v0.4.0) (2026-03-06)


### Features

* add CIS rules for AWS/Azure/GCP/GitHub + enhance MCP scan ([8eff94c](https://github.com/kexa-io/kxn/commit/8eff94cfa85294fef4438cd5774b494a662e63f7))
* add compliance framework mapping and remediation actions ([#11](https://github.com/kexa-io/kxn/issues/11)) ([ec8d54a](https://github.com/kexa-io/kxn/commit/ec8d54ae144f8dfe62653fb291c6c7c9ec37ef34))
* add SARIF output format for GitHub Security integration ([#14](https://github.com/kexa-io/kxn/issues/14)) ([e93f331](https://github.com/kexa-io/kxn/commit/e93f3318c58479eb6b598b3d115481e052a1c04c))
* expand Kubernetes native provider with 9 new resource types + CIS rules ([#13](https://github.com/kexa-io/kxn/issues/13)) ([b2f4136](https://github.com/kexa-io/kxn/commit/b2f413631d1efa593c12ab9d3892b176ef15d33b))

## [0.3.1](https://github.com/kexa-io/kxn/compare/kxn-v0.3.0...kxn-v0.3.1) (2026-03-06)


### Bug Fixes

* auto-detect data sources and support --resource-type all for Terraform providers ([#10](https://github.com/kexa-io/kxn/issues/10)) ([66c294c](https://github.com/kexa-io/kxn/commit/66c294c79729254f7ec86bd9b4f4c7c4958ef122))
* resolve clippy warnings breaking CI ([#8](https://github.com/kexa-io/kxn/issues/8)) ([2130e4a](https://github.com/kexa-io/kxn/commit/2130e4a167852dda1383da53d9352235da167923))

## [0.3.0](https://github.com/kexa-io/kxn/compare/kxn-v0.2.0...kxn-v0.3.0) (2026-03-06)


### Features

* add --json flag to scan command ([#5](https://github.com/kexa-io/kxn/issues/5)) ([2f9744f](https://github.com/kexa-io/kxn/commit/2f9744f9fb61c70d756df6a9beeaa1e121becbcf))
* add Proxmox support, SSH packages, fix NOT_ANY condition ([#7](https://github.com/kexa-io/kxn/issues/7)) ([3dd4e3a](https://github.com/kexa-io/kxn/commit/3dd4e3af27ccd99e09ba2ee72253c5e5c43dd374))

## [0.2.0](https://github.com/kexa-io/kxn/compare/kxn-v0.1.0...kxn-v0.2.0) (2026-03-05)


### Features

* add install.sh for private repo distribution ([372a30e](https://github.com/kexa-io/kxn/commit/372a30e2e97f4d850117f86a2c2b95a1d8b0c254))
* add Kubernetes and Helm profiles, fix msgpack DynamicPseudoType decoding ([715e7bf](https://github.com/kexa-io/kxn/commit/715e7bf61c427c7d44177db0801fa611c9a71207))
* add monitoring, cloud providers, save backends, init, watch webhooks ([6bd2ac9](https://github.com/kexa-io/kxn/commit/6bd2ac99bd837b1bd3392d7c23d531ae4ae66d5e))
* add monitoring, cloud providers, save backends, init, watch webhooks ([#1](https://github.com/kexa-io/kxn/issues/1)) ([729fb93](https://github.com/kexa-io/kxn/commit/729fb93b68d18e7078fbd6549356f0b168e67fbf))
* add provider profiles for AWS, Azure, GCP, GitHub, Cloudflare, Datadog ([0677d1d](https://github.com/kexa-io/kxn/commit/0677d1ddbbdcca8e91e8082ca19e6a9bc513dd8c))
* add provider profiles for O365 and Google Workspace ([3e7d7a5](https://github.com/kexa-io/kxn/commit/3e7d7a544ffb8ff61f6302ffcff0eacb386b6362))
* add Vault profile (4 types: auth_backends, namespaces, kv_secrets, pki_issuers) ([2a10a0a](https://github.com/kexa-io/kxn/commit/2a10a0ac22173ccb75c07270b855ace85723e8bf))
* enrich profiles with comprehensive data sources from agent research ([0857d9a](https://github.com/kexa-io/kxn/commit/0857d9af0281bd1ac31b96ee1b92d5a7ec36434c))
* kxn MVP - rules engine, providers, CLI, MCP server ([f711952](https://github.com/kexa-io/kxn/commit/f71195282a04669e219a5d63884cdbbbe464fb34))
* kxn.toml config with mandatory/optional rule sets ([4badd1e](https://github.com/kexa-io/kxn/commit/4badd1eff55ac59285be94bd3aed82e3f0a2d798))
* rule filtering with tags, include/exclude globs, and min-level ([42b290a](https://github.com/kexa-io/kxn/commit/42b290aa5874f4e5dae75e809581e89d462fd41e))


### Bug Fixes

* check/scan use rule.object to extract resources + type coercion ([ab019a7](https://github.com/kexa-io/kxn/commit/ab019a7d89fefa53aa278c5a3ce84b36f50e5ca2))
* configure release-please for Cargo workspace ([#2](https://github.com/kexa-io/kxn/issues/2)) ([cc21ed8](https://github.com/kexa-io/kxn/commit/cc21ed89b21ffabeecd22aff199c0fdf8b6ebb0f))
* host binaries on public homebrew-tap releases ([9a0554a](https://github.com/kexa-io/kxn/commit/9a0554a3bf7bb1dfb8d814f96d757f62c2784d50))
* release workflow cross-compilation and macos runner ([55f983e](https://github.com/kexa-io/kxn/commit/55f983eaae47186a5ee820f09688dad7c9f3503e))
* remove aarch64-linux target from release (needs cross toolchain) ([5d49f34](https://github.com/kexa-io/kxn/commit/5d49f348619803879e62651217e95b8d5fe2bc71))
* resolve all clippy warnings for CI ([a46b32f](https://github.com/kexa-io/kxn/commit/a46b32faf7a96b0c658b85adc11c3327dba9aac7))
* use GitHubPrivateRepositoryReleaseDownloadStrategy for homebrew ([4c8c6bf](https://github.com/kexa-io/kxn/commit/4c8c6bf7cd095f36803256b08d8a17f8883a3874))
* use simple release-type for Cargo workspace compatibility ([#3](https://github.com/kexa-io/kxn/issues/3)) ([e8e432f](https://github.com/kexa-io/kxn/commit/e8e432fdbf42510ea5aefb3c24b71369d8e07a6b))
