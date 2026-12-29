# FlowWeft: open-source contract

Project source is public under [Apache-2.0](LICENSE). The full supported local core includes UI, engine, rules, synthetic examples, tests, build recipes and resource/provider instructions without paid/cloud accounts, proprietary entitlements or sibling repositories. package.json private=true only prevents accidental npm publication.

Upstream dependencies retain their own licenses. Pin/inventory libraries, providers/images, rules, grammars and datasets at C02/C31; include distributable notices and source-build instructions. Unknown/restricted resources cannot silently become required core dependencies. Optional hosted/commercial adapters cannot gate the local core. Do not commit private source, secrets, incident data or license-unknown examples.

## Local workflow and distribution

The [local owner guide](docs/release/USER_GUIDE.md) covers a Linux source build, synthetic data, failure recovery and the limits of a single-owner workspace. The [source-build guide](docs/engineering/RESOURCE_BUILD.md) documents upstream inputs. [Third-party notices](THIRD_PARTY_NOTICES.md) and the [local archive guide](docs/release/ARTIFACTS.md) describe licenses and the generated inventory. The tutorial fixtures use CC0-1.0.

Local checks cover clone, restart and recovery. A public OSS v1 release still requires the [release gates](plans/release-gates.json), authenticated distribution and an installed workflow. See [contributing](CONTRIBUTING.md), [agent instructions](AGENTS.md) and [private vulnerability reporting](SECURITY.md).
