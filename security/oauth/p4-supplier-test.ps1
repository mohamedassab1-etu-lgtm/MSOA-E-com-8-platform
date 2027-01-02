# LAB9 Problem 4 - Suppliers scenario (Catalog) through the API Gateway, question 12.
# Usage (gateway port-forwarded on 8080), from the platform folder:
# .\security\oauth\p4-supplier-test.ps1 -ClientsFile C:\lab9\secrets\test-clients.json `
# -TokensFile C:\lab9\secrets\test-tokens.json
param(
    [string]$Gateway = "http://localhost:8080",
    [string]$ClientsFile = ".\test-clients.json",
    [string]$TokensFile = ".\test-tokens.json"
)
$ErrorActionPreference = "Stop"
$file = Get-Content $ClientsFile -Raw | ConvertFrom-Json
$C = $file.clients
$U = Get-Content $TokensFile -Raw | ConvertFrom-Json
$script:fails = 0

# One HTTP call; returns Status, Body and the WWW-Authenticate header, also for 4xx answers
function Send($Method, $Url, $Headers, $Body, $ContentType = "application/json") {
    $p = @{ UseBasicParsing = $true; Method = $Method; Uri = $Url; Headers = $Headers }
    if ($null -ne $Body) { $p.Body = $Body; $p.ContentType = $ContentType }
    try {
        $r = Invoke-WebRequest @p
        $www = $r.Headers["WWW-Authenticate"]
        return [pscustomobject]@{ Status = [int]$r.StatusCode; Body = $r.Content; Www = $www }
    } catch {
        $resp = $_.Exception.Response
        if ($null -eq $resp) {
            return [pscustomobject]@{ Status = 0; Body = $_.Exception.Message; Www = "" }
        }
        $www = $resp.Headers["WWW-Authenticate"]
        return [pscustomobject]@{ Status = [int]$resp.StatusCode; Body = $_.ErrorDetails.Message; Www = $www }
    }
}

# Client Credentials grant: client_id:client_secret in HTTP Basic, form body
function Get-Token($Client, $Scope) {
    $pair = "$($Client.client_id):$($Client.client_secret)"
    $basic = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair))
    $form = "grant_type=client_credentials"
    if ($Scope) { $form += "&scope=" + [Uri]::EscapeDataString($Scope) }
    $url = "$Gateway/api/auth/oauth/token"
    return Send POST $url @{ Authorization = "Basic $basic" } $form "application/x-www-form-urlencoded"
}

function Token($Client) { return ((Get-Token $Client).Body | ConvertFrom-Json).access_token }
function Bearer($Token) { return @{ Authorization = "Bearer $Token" } }

function Check($Name, $Result, $Expected, $Pattern) {
    $text = "$($Result.Body) $($Result.Www)"
    $ok = ($Result.Status -eq $Expected) -and ((-not $Pattern) -or ($text -match $Pattern))
    if ($ok) {
        Write-Host ("PASS {0} -> {1}" -f $Name, $Result.Status) -ForegroundColor Green
    } else {
        $script:fails++
        $msg = "FAIL {0} -> {1} (expected {2}) {3}" -f $Name, $Result.Status, $Expected, $text
        Write-Host $msg -ForegroundColor Red
    }
}

$P = "$Gateway/products"

Write-Host "--- 1. Tokens (Authorization Server behind the gateway)"
Check "1a wrong secret" (Get-Token $file.wrongSecret) 401 "invalid_client"
Check "1b scope not allowed" (Get-Token $C.supplierA "payments:read") 400 "invalid_scope"
$tA = Get-Token $C.supplierA
Check "1c supplier-a token" $tA 200 "catalog:create catalog:update"
$A = ($tA.Body | ConvertFrom-Json).access_token
$B = Token $C.supplierB
$N = Token $C.noScope
$X = Token $C.accounting

Write-Host "--- 2. Authorized operations"
$name = "LAB9 Desk " + (Get-Date -Format "HHmmss")
$body = '{"name":"' + $name + '","category":"Office","price":120,"supplier_id":"supplier-b"}'
$created = Send POST $P (Bearer $A) $body
Check "2a supplier-a creates a product (owner from token)" $created 201 '"supplier_id":"supplier-a"'
$id = ($created.Body | ConvertFrom-Json).id
$r = Send PATCH "$P/$id" (Bearer $A) '{"description":"Adjustable height"}'
Check "2b supplier-a updates its own product" $r 200 "Adjustable height"
Check "2c public read shows the product" (Send GET "$P/$id" @{} $null) 200 ([regex]::Escape($name))

Write-Host "--- 3. Rejected operations"
Check "3a no token" (Send POST $P @{} $body) 401 "Bearer"
$r = Send PATCH "$P/$id" (Bearer $B) '{"name":"Hacked"}'
Check "3b supplier-b updates the product of supplier-a" $r 403 "own products"
Check "3c partner without scope creates" (Send POST $P (Bearer $N) $body) 403 "insufficient_scope"
$r = Send PATCH "$P/$id" (Bearer $A) '{"price":1}'
Check "3d supplier changes the price in PATCH" $r 400 "administrator"
$r = Send PATCH "$P/$id/price" (Bearer $A) '{"price":1}'
Check "3e supplier uses the ADMIN price route" $r 403
Check "3f supplier deletes" (Send DELETE "$P/$id" (Bearer $A) $null) 403
Check "3g accounting token on Catalog (wrong audience)" (Send POST $P (Bearer $X) $body) 401
$r = Send PATCH "$P/1" (Bearer $A) '{"name":"Mine"}'
Check "3h supplier on a product without owner (id 1)" $r 403

Write-Host "--- 4. Problem 2 unchanged (user tokens)"
$r = Send PATCH "$P/$id/price" (Bearer $U.validAdmin) '{"price":99}'
Check "4a ADMIN user changes the price" $r 200 '"price":99(\.0)?[,}]'
Check "4b CUSTOMER user cannot create" (Send POST $P (Bearer $U.validCustomer) $body) 403

if ($script:fails -eq 0) {
    Write-Host "ALL TESTS PASSED" -ForegroundColor Green
} else {
    Write-Host "$($script:fails) TEST(S) FAILED" -ForegroundColor Red
}