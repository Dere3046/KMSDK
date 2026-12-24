# LKM-SDK

package manager for the Dere3046 LKM ecosystem. the registry maps
every lib to its repo and a recommended rev, modules deploy deps
through the sdk CLI instead of hand vendoring.

## layout

- libs.lst       registry: name, git url (or builtin), recommended rev, purpose
- scripts/sdk    CLI: ls, add, remove, update, latest, bump-builtin, self, audit, install
- scripts/deploy-deps.sh   core: closure resolve, sparse builtin extract, clone, verify
- scripts/sync.sh          clone all libs into libs/ (gitignored)

## module usage

```sh
scripts/fetch-deps.sh    # sparse clone SDK (.sdk has no builtin/), deploy deps
.sdk/scripts/sdk ls      # list registry
.sdk/scripts/sdk add HooKern        # add by recommended rev
.sdk/scripts/sdk add atmm           # add builtin pinned to its KMSDK commit
.sdk/scripts/sdk update KallRecon   # bump to recommended rev
.sdk/scripts/sdk update atmm latest # bump builtin to its latest KMSDK commit
.sdk/scripts/sdk install            # deploy deps.lst, closure auto
```

builtin libs are stored in `builtin/<name>/` inside KMSDK, not checked out into `.sdk/`, and extracted on demand into `deps/<name>/` by commit rev (recorded in `deps/<name>/.kmsdk-rev`). legacy `deps.lst` entries using `-` resolve to the recommended rev in `libs.lst`. maintainers refresh builtin revs with `scripts/sdk bump-builtin [name]`.

module deps.lst holds only name and rev, urls come from the registry.
the module pins the SDK rev in .sdk-version, deployments reproduce.

## add a lib to the registry

the lib repo carries its own deps.mk metadata, append one line to
libs.lst and bump the recommended revs, modules pick it up with
sdk update.
