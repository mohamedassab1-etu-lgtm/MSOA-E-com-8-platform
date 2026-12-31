# LAB9 Problem 3 - one Kubernetes Secret per service (tls.crt, tls.key, ca.crt).
param([string]$Namespace = "msoa-labs", [string]$CertDir = "$PSScriptRoot/certs")
$ErrorActionPreference = "Stop"
$services = "auth-service", "catalog-service", "inventory-service",
            "orders-service", "payments-service", "shipping-service"
foreach ($s in $services) {
    kubectl -n $Namespace create secret generic "mtls-$s" `
        "--from-file=tls.crt=$CertDir/$s.crt" `
        "--from-file=tls.key=$CertDir/$s.key" `
        "--from-file=ca.crt=$CertDir/ca.crt" `
        --dry-run=client -o yaml | kubectl apply -f -
}
kubectl -n $Namespace create secret generic mtls-rogue `
    "--from-file=tls.crt=$CertDir/rogue-payments-service.crt" `
    "--from-file=tls.key=$CertDir/rogue-payments-service.key" `
    "--from-file=ca.crt=$CertDir/ca.crt" `
    --dry-run=client -o yaml | kubectl apply -f -
kubectl -n $Namespace get secrets | Select-String mtls