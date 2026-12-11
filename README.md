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

### Running the bridge locally

1. Fetch goldmane secrets

```bash
kubectl get secrets -n calico-system goldmane-key-pair -o yaml | yq '.data.["tls.crt"]' | base64 -d > tls.crt
kubectl get secrets -n calico-system goldmane-key-pair -o yaml | yq '.data.["tls.key"]' | base64 -d > tls.key
kubectl get cm -n calico-system goldmane-ca-bundle -o yaml | yq '.data.["ca.crt"]' > ca.crt
```

2. Port-forward goldmane

```bash
kubectl port-forward -n calico-system deployments/goldmane 7443
```

3. Start the bridge

```bash
go run . --goldmane-target=localhost:7443 --goldmane-tls-key-file=tls.key --goldmane-tls-crt-file=tls.crt --goldmane-tls-ca-crt-file=ca.crt \
  --tls-skip-verify # goldmane certificate is not valid for localhost servername
```

## Using Hubble CLI

### Bridge running in-cluster

If your bridge is running your cluster, make sure to include `--port-forward --kube-namespace=calico-system` flags.

```bash
hubble observe --print-policy-names --follow
```
