# Goldmane Hubble bridge

Allow using Hubble CLI with calico goldmane backend

## Get started

### Local

```bash
# create kind cluster
$ kind create cluster --config=hack/kind.yaml

# deploy calico
$ kubectl apply -k hack/ --server-side --force-conflicts

# deploy bridge
$ skaffold run
```

## Using Hubble CLI

```bash
hubble --port-forward --kube-namespace=calico-system observe --print-policy-names --follow
```
