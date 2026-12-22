# kubetriage

A read-only command line tool that finds the root cause of Kubernetes failures.

One bad memory limit can show up as a crashing pod, a service with no endpoints and an ingress returning 503s. `kubetriage` links them and tells you which one to fix.

```console
$ kubetriage --snapshot examples/checkout-outage.json
2 problems, 2 knock-on effects

CRITICAL  Pod/shop/checkout-7c9d-k2x (+1 more)
  container app was killed for running out of memory [out-of-memory]
    - memory limit: 256Mi
    - restarts: 4
    > Compare memory use over time with the limit. A steady climb means a leak; raising the limit only delays it.
    > If use is flat but close to the limit, raise the limit.
    causes: Ingress/shop/shop: service checkout has no pod that stays ready, so requests fail
    causes: Service/shop/checkout: service has pods, but none stays ready to take traffic

CRITICAL  Pod/shop/reports-0
  memory request 16384Mi is more than any node offers (7168Mi) [unschedulable]
    - ip-10-0-1-10: not enough memory: 6912Mi free, 16384Mi requested
    - ip-10-0-2-20: not enough memory: 6912Mi free, 16384Mi requested
    - scheduler: 0/2 nodes are available: 2 Insufficient memory.
    > More nodes of the same size will not help. Lower the request or use larger nodes.
```

## Install

Python 3.11+ and `kubectl` are required. There are no other runtime dependencies.

```sh
pipx install git+https://github.com/kazenabor10-source/kubetriage
```

## Use

```sh
kubetriage                           # current kubectl context
kubetriage --context prod -n shop    # one namespace, plus outside causes such as a failed node
kubetriage --save incident.json      # keep the evidence before the cluster changes
kubetriage --snapshot incident.json  # diagnose again later, offline
kubetriage --format json --fail-on warning
```

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing at or above `--fail-on` (default `critical`) |
| 1 | Findings at or above `--fail-on` |
| 2 | The cluster or snapshot could not be read |

## What it checks

| Area | Checks |
| --- | --- |
| Workloads | Crash loops, out-of-memory kills, image pulls, missing ConfigMaps and Secrets, failing readiness probes |
| Scheduling | Why each node rejects a pending pod, and whether more nodes would help |
| Networking | Services with no pods or no ready pods, wrong named ports, broken ingress backends and classes, cluster DNS, egress policies that block DNS |
| Storage | Lost and pending claims, missing storage classes |
| Nodes and scaling | Unready nodes, node pressure, blind or maxed-out autoscalers, disruption budgets that block drains |

## How it works

1. **Collect.** `kubectl get` reads each resource type once into a snapshot. If access to one type is denied, the report lists it as not checked.
2. **Check.** Each rule is a plain function from a snapshot to findings. Rules never call the cluster, so they are tested without one.
3. **Correlate.** A finding can name the objects that would explain it. The engine follows those links to the last failing object and reports that as the cause.

To add a check, write a function in `src/kubetriage/rules/` with the `@rule` decorator.

## Access and privacy

- It only lists resources. [docs/clusterrole.yaml](docs/clusterrole.yaml) has the minimum permissions.
- It keeps the names of Secrets and ConfigMaps, never their values.
- It drops literal environment variable values and pod annotations from what it reads. Container commands and arguments stay in saved snapshots, so check a snapshot before you share it.

## Known limits

- Scheduling checks cover CPU, memory, pod count, taints, selectors and node affinity. For topology spread, pod affinity and volume zones, it shows the scheduler's own message.
- The DNS policy check looks at ports, not at which destinations a rule allows.
- It sees one moment in time. A container that is up between two crashes is still reported if it restarted at least three times and last crashed within ten minutes.
- It does not read logs, events or metrics.

## Develop

```sh
pip install -e ".[dev]"
ruff check . && mypy && pytest
```
