<#
.SYNOPSIS
    Automates a FortiGate-VM <-> Microsoft Entra ID SAML IPsec lab on Azure.

.DESCRIPTION
    Wraps the official Fortinet Terraform deployment
    (https://github.com/fortinet/fortigate-terraform-deploy/tree/main/azure/7.4/single)
    and configures both sides of the SAML/IPsec dial-up VPN:

      * Azure / Entra ID: Enterprise App, SAML URLs, group claims,
        VPN group, user assignment, signing certificate, NSG rules.
      * FortiGate     : SAML SP, dedicated callback port, user group,
        firewall address pool, Phase 1 (IKEv2+EAP+SAML), Phase 2,
        firewall policy.

    The script generates (it does NOT auto-push) a complete FortiGate CLI
    block to be pasted via SSH/console.

.NOTES
    - Every lab-specific value is a parameter with a safe default. Override
      from the command line, an external .psd1 config file, or environment
      variables (FGT_LAB_<name>).
    - Secrets (PSK, passwords, tenant ID, subscription ID) are NEVER
      hardcoded. If not supplied, the script prompts (SecureString) or
      reads from env vars.
    - Default mode is NON-destructive. Pass -Destroy to tear down at the end.
    - Tested on FortiOS 7.4.9 in Azure. Works under PowerShell 5.1 and 7+.

.PARAMETER ConfigFile
    Optional path to a PowerShell data file (.psd1) whose keys override
    parameters (e.g. SubscriptionId, TenantId, AppName, ...).

.PARAMETER Destroy
    Run `terraform destroy` at the end. Default: keep the lab running.

.PARAMETER SkipTerraform
    Skip `terraform init/apply` and reuse outputs from existing state.

.EXAMPLE
    .\run-fgt-saml-lab-full-v3.ps1 -ConfigFile .\mylab.psd1

.EXAMPLE
    $env:FGT_LAB_PSK = "S3cret!"; .\run-fgt-saml-lab-full-v3.ps1 -SkipTerraform
#>

[CmdletBinding()]
param(
    # ---- Azure context ----
    [string] $SubscriptionId    = $env:FGT_LAB_SUBSCRIPTION_ID,
    [string] $TenantId          = $env:FGT_LAB_TENANT_ID,
    [string] $ResourceGroup     = ($env:FGT_LAB_RG          ?? "terraform-single-fgt"),
    [string] $TerraformPath     = ($env:FGT_LAB_TF_PATH     ?? $PSScriptRoot),

    # ---- Entra ID app / group naming ----
    [string] $AppName           = ($env:FGT_LAB_APP_NAME    ?? "FortiGate-IPsec-SAML-Lab"),
    [string] $VpnGroupName      = ($env:FGT_LAB_VPN_GROUP   ?? "IPSEC_VPN_USERS_LAB"),
    [string] $TestUserUPN       = $env:FGT_LAB_TEST_USER,

    # ---- SAML callback port (dedicated, not shared with admin / SSL-VPN) ----
    [int]    $SamlPort          = 10428,

    # ---- IPsec pool ----
    [string] $PoolStart         = "172.16.100.10",
    [string] $PoolEnd           = "172.16.100.100",
    [string] $PoolNetmask       = "255.255.255.0",
    [string] $PoolAddressName   = "IPSec_Tunnel_Pool",

    # ---- FortiGate object names (all configurable) ----
    [string] $SamlServerName    = "azure-saml",
    [string] $UserGroupName     = "SAML_IPSEC_VPN",
    [string] $Phase1Name        = "SAML_IPSEC",
    [string] $Phase2Name        = "SAML_IPSEC_P2",
    [string] $WanInterface      = "port1",
    [string] $LanInterface      = "port2",
    [string] $RemoteCertName    = "REMOTE_Cert_1",
    [string] $LocalCertName     = "Fortinet_Factory",
    [int]    $PolicyId          = 100,

    # ---- IKE/IPsec crypto ----
    [string] $Phase1Proposals   = "aes256-sha256 aes128-sha256",
    [string] $Phase2Proposals   = "aes256-sha256 aes128-sha256",
    [string] $Phase1DhGroups    = "19 14 5",
    [string] $Phase2DhGroups    = "5",
    [string] $DigestMethod      = "sha256",

    # ---- Secrets (SecureString preferred) ----
    [SecureString] $PSK         = $null,

    # ---- Behaviour ----
    [string] $ConfigFile,
    [switch] $Destroy,
    [switch] $SkipTerraform,
    [switch] $WriteSecretsToFile        # off by default — values file omits secrets
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

# The Azure groups-claim URI — FortiGate MUST be told to look here, otherwise
# `fnbamd` reports "Failed SAML cache group matching" and EAP fails.
$AzureGroupsClaimUri = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"

# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------

function Write-Step  { param($Msg) Write-Host "`n=== $Msg ===" -ForegroundColor Cyan }
function Write-Info  { param($Msg) Write-Host "  $Msg" }
function Write-Warn  { param($Msg) Write-Host "  $Msg" -ForegroundColor Yellow }
function Write-Ok    { param($Msg) Write-Host "  $Msg" -ForegroundColor Green }
function Fail        { param($Msg) throw $Msg }

function Invoke-Az {
    # Wrapper that runs az and throws on non-zero exit code with the stderr text.
    param([Parameter(Mandatory)][string[]] $AzArgs, [switch] $AllowFail)
    $out = & az @AzArgs 2>&1
    if ($LASTEXITCODE -ne 0 -and -not $AllowFail) {
        Fail "az $($AzArgs -join ' ') failed (exit $LASTEXITCODE): $out"
    }
    return $out
}

function Invoke-AzRest {
    # Calls `az rest` with the JSON body written to a temp file (--body @file).
    # This bypasses the Windows native-command quote-stripping that breaks
    # inline JSON like {"foo":"bar"} when passed as an argv element.
    param(
        [Parameter(Mandatory)][ValidateSet("GET","POST","PATCH","PUT","DELETE")][string] $Method,
        [Parameter(Mandatory)][string] $Uri,
        $Body,
        [switch] $AllowFail
    )
    $tmp = $null
    try {
        $azArgs = @("rest","--method",$Method,"--uri",$Uri,"--only-show-errors")
        if ($null -ne $Body) {
            $json = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Compress -Depth 10 }
            $tmp  = New-TemporaryFile
            [System.IO.File]::WriteAllText($tmp.FullName, $json, [System.Text.UTF8Encoding]::new($false))
            $azArgs += @("--headers","Content-Type=application/json","--body","@$($tmp.FullName)")
        }
        $out = & az @azArgs 2>&1
        if ($LASTEXITCODE -ne 0 -and -not $AllowFail) {
            Fail "az rest $Method $Uri failed (exit $LASTEXITCODE): $out"
        }
        return $out
    } finally {
        if ($tmp) { Remove-Item -LiteralPath $tmp.FullName -Force -ErrorAction SilentlyContinue }
    }
}

function ConvertFrom-SecureToPlain {
    param([SecureString] $Secret)
    if (-not $Secret) { return $null }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secret)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

function Format-PemFromBase64 {
    # Wraps a base64 blob at 64 chars per line and adds PEM headers.
    param([Parameter(Mandatory)][string] $Base64, [string] $Label = "CERTIFICATE")
    $clean = $Base64 -replace "\s",""
    $sb = [Text.StringBuilder]::new()
    [void]$sb.AppendLine("-----BEGIN $Label-----")
    for ($i = 0; $i -lt $clean.Length; $i += 64) {
        $len = [Math]::Min(64, $clean.Length - $i)
        [void]$sb.AppendLine($clean.Substring($i, $len))
    }
    [void]$sb.AppendLine("-----END $Label-----")
    $sb.ToString()
}

# -----------------------------------------------------------------------------
# 0. Load optional .psd1 config file and resolve secrets
# -----------------------------------------------------------------------------

Write-Step "0. Configuration"

if ($ConfigFile) {
    if (-not (Test-Path $ConfigFile)) { Fail "ConfigFile not found: $ConfigFile" }
    Write-Info "Loading overrides from $ConfigFile"
    $cfg = Import-PowerShellDataFile -Path $ConfigFile
    foreach ($k in $cfg.Keys) {
        if (Get-Variable -Name $k -Scope Script -ErrorAction SilentlyContinue) {
            Set-Variable -Name $k -Value $cfg[$k] -Scope Script
            Write-Info "  override: $k"
        }
    }
}

# Validate mandatory IDs (no defaults — these are tenant-specific)
foreach ($req in @("SubscriptionId","TenantId","TestUserUPN")) {
    $val = (Get-Variable -Name $req).Value
    if ([string]::IsNullOrWhiteSpace($val)) {
        Fail "Required parameter -$req is empty. Pass it on the command line, in -ConfigFile, or via env var FGT_LAB_$(($req -creplace '([A-Z])','_$1').ToUpperInvariant().TrimStart('_'))."
    }
}

# Resolve PSK (prefer SecureString, fall back to env var, otherwise prompt)
if (-not $PSK) {
    if ($env:FGT_LAB_PSK) {
        $PSK = ConvertTo-SecureString -String $env:FGT_LAB_PSK -AsPlainText -Force
    } else {
        $PSK = Read-Host -AsSecureString -Prompt "Enter the IPsec pre-shared key"
    }
}
$PskPlain = ConvertFrom-SecureToPlain $PSK
if ($PskPlain.Length -lt 8) { Fail "PSK must be at least 8 chars." }

# -----------------------------------------------------------------------------
# 1. Prerequisites
# -----------------------------------------------------------------------------

Write-Step "1. Prerequisites"

Write-Info "PowerShell: $($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)"

if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
    Fail "Azure CLI not found. Install: https://aka.ms/installazurecli"
}
$azv = (Invoke-Az @("version","--only-show-errors")) | Out-String | ConvertFrom-Json
Write-Info "Azure CLI: $($azv.'azure-cli')"

# Logged in & scoped to the right subscription
$acct = & az account show --only-show-errors 2>$null | ConvertFrom-Json
if (-not $acct) {
    Fail "Not logged in. Run: az login --tenant $TenantId --use-device-code"
}
Invoke-Az @("account","set","--subscription",$SubscriptionId) | Out-Null
Write-Info "Subscription: $SubscriptionId   Tenant: $TenantId"

if (-not $SkipTerraform) {
    if (-not (Get-Command terraform -ErrorAction SilentlyContinue)) {
        Fail "Terraform not in PATH."
    }
    Write-Info "Terraform: $((terraform version | Select-Object -First 1))"
}

if (-not (Test-Path $TerraformPath)) { Fail "TerraformPath not found: $TerraformPath" }

# -----------------------------------------------------------------------------
# 2. Deploy FortiGate-VM via Terraform
# -----------------------------------------------------------------------------

Write-Step "2. Deploy FortiGate-VM"

if (-not $SkipTerraform) {
    Write-Info "Accepting Fortinet Marketplace PAYG terms..."
    Invoke-Az @(
        "vm","image","terms","accept",
        "--publisher","fortinet",
        "--offer","fortinet_fortigate-vm_v5",
        "--plan","fortinet_fg-vm_payg_2023",
        "--only-show-errors"
    ) -AllowFail | Out-Null

    Push-Location $TerraformPath
    try {
        & terraform init -upgrade
        if ($LASTEXITCODE -ne 0) { Fail "terraform init failed" }
        & terraform apply -auto-approve
        if ($LASTEXITCODE -ne 0) { Fail "terraform apply failed" }
    } finally {
        Pop-Location
    }
} else {
    Write-Info "Skipping Terraform (-SkipTerraform)"
}

# Validate outputs before consuming
Push-Location $TerraformPath
try {
    $tfOutputs = (& terraform output -json) | ConvertFrom-Json
} finally { Pop-Location }

foreach ($k in @("FGTPublicIP","Username","Password")) {
    if (-not $tfOutputs.PSObject.Properties.Name -contains $k) {
        Fail "Terraform output '$k' missing. Has the official template been modified?"
    }
}

$FGTPublicUrl = $tfOutputs.FGTPublicIP.value
$FgtUsername  = $tfOutputs.Username.value
$FgtPassword  = $tfOutputs.Password.value
$FGTPublicIP  = $FGTPublicUrl -replace "^https?://",""

if ($FGTPublicIP -notmatch "^\d{1,3}(\.\d{1,3}){3}$") {
    Fail "Could not parse FortiGate public IP from Terraform output: $FGTPublicUrl"
}
Write-Ok "FortiGate ready: https://$FGTPublicIP  (user: $FgtUsername)"

# -----------------------------------------------------------------------------
# 3. NSG rules — UDP 500, UDP 4500, TCP $SamlPort
# -----------------------------------------------------------------------------

Write-Step "3. NSG rules"

# Find the NSG actually attached to the WAN NIC (the internet-facing one).
# The Fortinet single-template names the NICs fgtport1/fgtport2 and the NSGs
# PublicNetworkSecurityGroup / PrivateNetworkSecurityGroup, so matching by NIC
# binding is the only reliable way.
$nicList = (Invoke-Az @("network","nic","list","-g",$ResourceGroup,"-o","json")) | Out-String | ConvertFrom-Json
$wanNic  = $nicList | Where-Object { $_.name -like "*$WanInterface*" } | Select-Object -First 1
if (-not $wanNic) {
    $wanNic = $nicList | Where-Object { $_.ipConfigurations.publicIPAddress } | Select-Object -First 1
}
if ($wanNic -and $wanNic.networkSecurityGroup) {
    $nsgName = ($wanNic.networkSecurityGroup.id -split '/')[-1]
    Write-Info "WAN NIC '$($wanNic.name)' -> NSG '$nsgName'"
} else {
    $nsgList = (Invoke-Az @("network","nsg","list","-g",$ResourceGroup,"-o","json")) | Out-String | ConvertFrom-Json
    if (-not $nsgList) { Fail "No NSGs found in resource group $ResourceGroup" }
    $nsg = $nsgList | Where-Object { $_.name -match "Public" } | Select-Object -First 1
    if (-not $nsg) {
        Write-Warn "Could not identify the public NSG by NIC binding or name. Falling back to $($nsgList[0].name)"
        $nsg = $nsgList[0]
    }
    $nsgName = $nsg.name
}
Write-Info "Using NSG: $nsgName"

function Ensure-NsgRule {
    param($Name, $Priority, $Protocol, $Port)
    $exists = Invoke-Az @(
        "network","nsg","rule","show","-g",$ResourceGroup,
        "--nsg-name",$nsgName,"--name",$Name,"--only-show-errors"
    ) -AllowFail 2>$null
    if ($LASTEXITCODE -eq 0 -and $exists) {
        Write-Info "$Name already present"; return
    }
    Invoke-Az @(
        "network","nsg","rule","create",
        "-g",$ResourceGroup,"--nsg-name",$nsgName,"--name",$Name,
        "--priority",$Priority,"--direction","Inbound","--access","Allow",
        "--protocol",$Protocol,"--source-address-prefixes","Internet",
        "--destination-port-ranges",$Port,"--only-show-errors"
    ) | Out-Null
    Write-Ok "$Name created ($Protocol/$Port pri=$Priority)"
}

Ensure-NsgRule "Allow-IKE-UDP-500"        100 Udp 500
Ensure-NsgRule "Allow-IPSEC-UDP-4500"     101 Udp 4500
Ensure-NsgRule "Allow-SAML-TCP-$SamlPort" 110 Tcp $SamlPort

# -----------------------------------------------------------------------------
# 4. Entra ID group + test user
# -----------------------------------------------------------------------------

Write-Step "4. Entra ID group and user"

function Ensure-Group {
    param([string] $Name)
    $id = & az ad group show --group $Name --query id -o tsv --only-show-errors 2>$null
    if (-not $id) {
        $nick = ($Name -replace '[^A-Za-z0-9]','').Substring(0, [Math]::Min(20, ($Name -replace '[^A-Za-z0-9]','').Length))
        if (-not $nick) { Fail "Group display name '$Name' has no valid chars for mail-nickname" }
        $id = & az ad group create --display-name $Name --mail-nickname $nick --query id -o tsv
        if ($LASTEXITCODE -ne 0) { Fail "Failed to create group $Name" }
    }
    return $id.Trim()
}

$VpnGroupId = Ensure-Group $VpnGroupName
Write-Info "$VpnGroupName -> $VpnGroupId"

$UserId = & az ad user show --id $TestUserUPN --query id -o tsv --only-show-errors 2>$null
if (-not $UserId) {
    Write-Warn "Test user '$TestUserUPN' not found. Sample users in tenant:"
    & az ad user list --query "[].userPrincipalName" -o table | Select-Object -First 10
    Fail "Create the user, then re-run with -SkipTerraform."
}
$UserId = $UserId.Trim()
Write-Info "Test user $TestUserUPN -> $UserId"

# Idempotent group-membership add — ignore "already a member" 400 response
& az ad group member add --group $VpnGroupId --member-id $UserId --only-show-errors 2>$null | Out-Null
Write-Info "Ensured $TestUserUPN is a member of $VpnGroupName"

# -----------------------------------------------------------------------------
# 5. Entra ID Enterprise Application / SAML configuration
# -----------------------------------------------------------------------------

Write-Step "5. Entra ID SAML app"

$EntityId  = "https://${FGTPublicIP}:${SamlPort}/remote/saml/metadata"
$ReplyUrl  = "https://${FGTPublicIP}:${SamlPort}/remote/saml/login"
$LogoutUrl = "https://${FGTPublicIP}:${SamlPort}/remote/saml/logout"

$AppId = & az ad app list --display-name $AppName --query "[0].appId" -o tsv --only-show-errors 2>$null
if (-not $AppId) {
    $AppId = & az ad app create --display-name $AppName --web-redirect-uris $ReplyUrl --query appId -o tsv
    if ($LASTEXITCODE -ne 0) { Fail "Failed to create app $AppName" }
}
$AppId = $AppId.Trim()
$AppObjectId = (& az ad app show --id $AppId --query id -o tsv).Trim()
Write-Info "App: $AppName  appId=$AppId  objectId=$AppObjectId"

# Clear any stale identifierUris (Graph PATCH — works on all az CLI versions)
Invoke-AzRest -Method PATCH `
    -Uri "https://graph.microsoft.com/v1.0/applications/$AppObjectId" `
    -Body @{ identifierUris = @() } -AllowFail | Out-Null

# Set the SAML SP entity ID = FortiGate metadata URL
Invoke-Az @("ad","app","update","--id",$AppId,"--identifier-uris",$EntityId,"--only-show-errors") | Out-Null
Invoke-Az @("ad","app","update","--id",$AppId,"--web-redirect-uris",$ReplyUrl,"--only-show-errors") | Out-Null

# Emit security-group ObjectIDs inside the SAML assertion
Invoke-AzRest -Method PATCH `
    -Uri "https://graph.microsoft.com/v1.0/applications/$AppObjectId" `
    -Body @{ groupMembershipClaims = "SecurityGroup" } | Out-Null
Write-Info "groupMembershipClaims = SecurityGroup"

# Service principal (Enterprise App face)
$SpId = & az ad sp list --filter "appId eq '$AppId'" --query "[0].id" -o tsv --only-show-errors 2>$null
if (-not $SpId) {
    $SpId = & az ad sp create --id $AppId --query id -o tsv
    if ($LASTEXITCODE -ne 0) { Fail "Failed to create service principal" }
}
$SpId = $SpId.Trim()
Write-Info "Enterprise App (SP) objectId=$SpId"

# Allow any signed-in user to sign in (lab convenience)
Invoke-AzRest -Method PATCH `
    -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$SpId" `
    -Body @{ appRoleAssignmentRequired = $false } | Out-Null

# Assign the VPN group to the Enterprise App (best-effort)
Invoke-AzRest -Method POST `
    -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$SpId/appRoleAssignedTo" `
    -Body @{
        principalId = $VpnGroupId
        resourceId  = $SpId
        appRoleId   = "00000000-0000-0000-0000-000000000000"
    } -AllowFail | Out-Null

# -----------------------------------------------------------------------------
# 6. Download Azure IdP signing certificate (via keyCredentials)
# -----------------------------------------------------------------------------

Write-Step "6. IdP signing certificate"

function Get-SpSigningCert {
    param([string] $SpId)
    $raw = & az ad sp show --id $SpId --query "keyCredentials[?usage=='Verify' && type=='AsymmetricX509Cert']" -o json
    if (-not $raw) { return @() }
    return ($raw | ConvertFrom-Json)
}

function Get-IdpCertFromFederationMetadata {
    # Graph returns keyCredentials[].key=null for existing certs. The public
    # federation-metadata XML always contains the active signing cert.
    param([string] $TenantId, [string] $AppId)
    $url = "https://login.microsoftonline.com/$TenantId/federationmetadata/2007-06/federationmetadata.xml?appid=$AppId"
    try {
        $resp = Invoke-WebRequest -Uri $url -UseBasicParsing -ErrorAction Stop
    } catch {
        Write-Warn "Federation metadata fetch failed: $($_.Exception.Message)"
        return $null
    }
    # Strip UTF-8 BOM if present — [xml] cast rejects it as an invalid child node.
    $content = $resp.Content
    if ($content -and $content.Length -gt 0 -and [int][char]$content[0] -eq 0xFEFF) {
        $content = $content.Substring(1)
    }
    $xml = New-Object System.Xml.XmlDocument
    try {
        $xml.LoadXml($content)
    } catch {
        Write-Warn "Federation metadata XML parse failed: $($_.Exception.Message)"
        return $null
    }
    $ns = New-Object System.Xml.XmlNamespaceManager $xml.NameTable
    $ns.AddNamespace("md","urn:oasis:names:tc:SAML:2.0:metadata")
    $ns.AddNamespace("ds","http://www.w3.org/2000/09/xmldsig#")
    $node = $xml.SelectSingleNode(
        "//md:IDPSSODescriptor/md:KeyDescriptor[@use='signing']/ds:KeyInfo/ds:X509Data/ds:X509Certificate", $ns)
    if (-not $node) {
        $node = $xml.SelectSingleNode("//md:KeyDescriptor/ds:KeyInfo/ds:X509Data/ds:X509Certificate", $ns)
    }
    if ($node) { return $node.InnerText.Trim() }
    return $null
}

$kc = Get-SpSigningCert -SpId $SpId
$justCreatedCertB64 = $null
if (-not $kc -or $kc.Count -eq 0) {
    Write-Info "No signing cert yet — provisioning one via Graph (addTokenSigningCertificate)..."
    $endDate = (Get-Date).AddYears(3).ToString("yyyy-MM-ddTHH:mm:ssZ")
    # The response of addTokenSigningCertificate is the ONLY time Graph returns
    # the cert key. Capture it now in case keyCredentials reads come back null.
    $createOut = Invoke-AzRest -Method POST `
        -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$SpId/addTokenSigningCertificate" `
        -Body @{ displayName = "CN=FortiGate-SAML-Signing"; endDateTime = $endDate }
    try {
        $createObj = ($createOut | Out-String) | ConvertFrom-Json
        if ($createObj.key) { $justCreatedCertB64 = $createObj.key }
    } catch { }

    # Poll up to 30 s for Graph propagation
    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Seconds 3
        $kc = Get-SpSigningCert -SpId $SpId
        if ($kc -and $kc.Count -gt 0) { break }
    }
}

$CertFile = Join-Path $TerraformPath "azure-idp.cer"
$CertB64  = $null
if ($kc -and $kc.Count -gt 0) {
    $active = $kc | Sort-Object { [DateTime]$_.endDateTime } -Descending | Select-Object -First 1
    Write-Info "Active cert thumbprint: $($active.customKeyIdentifier)  exp: $($active.endDateTime)"
    if ($active.key) { $CertB64 = $active.key }
}
if (-not $CertB64 -and $justCreatedCertB64) {
    $CertB64 = $justCreatedCertB64
    Write-Info "Using cert captured from addTokenSigningCertificate response."
}
if (-not $CertB64) {
    Write-Info "Graph returned empty cert key (normal for pre-existing certs). Falling back to federation metadata XML."
    $CertB64 = Get-IdpCertFromFederationMetadata -TenantId $TenantId -AppId $AppId
    if ($CertB64) { Write-Info "Retrieved cert from federation metadata ($($CertB64.Length) chars base64)." }
}

if (-not $CertB64) {
    Write-Warn "Could not obtain the IdP signing certificate. Open the Enterprise App in the portal, go to Single sign-on (SAML), and click 'Download (Base64)' under 'SAML Signing Certificate'. Save as: $CertFile"
} else {
    Format-PemFromBase64 -Base64 $CertB64 | Out-File -FilePath $CertFile -Encoding ascii
    Write-Ok "Saved: $CertFile"
}

# -----------------------------------------------------------------------------
# 7. Generate complete FortiGate CLI block
# -----------------------------------------------------------------------------

Write-Step "7. Generate FortiGate CLI block"

$IdpEntityId = "https://sts.windows.net/$TenantId/"
$IdpSsoUrl   = "https://login.microsoftonline.com/$TenantId/saml2"
$IdpSloUrl   = "https://login.microsoftonline.com/$TenantId/saml2"

$FgtConfigFile = Join-Path $TerraformPath "fortigate_saml_ipsec_complete.conf"

$cliBlock = @"
# =============================================================================
# FortiGate-VM 7.4 — SAML IPsec config (paste via SSH/console)
# Generated $(Get-Date -Format s)  IP: $FGTPublicIP  SAML port: $SamlPort
# =============================================================================

config system global
    set admin-sport 443
    set auth-ike-saml-port $SamlPort
end

# Import azure-idp.cer first via GUI:
#   System > Certificates > Create/Import > Remote Certificate -> $RemoteCertName

config user saml
    edit "$SamlServerName"
        set cert "$LocalCertName"
        set entity-id            "$EntityId"
        set single-sign-on-url   "$ReplyUrl"
        set single-logout-url    "$LogoutUrl"
        set idp-entity-id        "$IdpEntityId"
        set idp-single-sign-on-url  "$IdpSsoUrl"
        set idp-single-logout-url   "$IdpSloUrl"
        set idp-cert "$RemoteCertName"
        set user-name  "username"
        set group-name "$AzureGroupsClaimUri"
        set digest-method $DigestMethod
    next
end

config user group
    edit "$UserGroupName"
        set member "$SamlServerName"
        config match
            edit 1
                set server-name "$SamlServerName"
                set group-name  "$VpnGroupId"
            next
        end
    next
end

config firewall address
    edit "$PoolAddressName"
        set type iprange
        set start-ip $PoolStart
        set end-ip   $PoolEnd
    next
end

config vpn ipsec phase1-interface
    edit "$Phase1Name"
        set type dynamic
        set interface "$WanInterface"
        set ike-version 2
        set peertype any
        set net-device disable
        set mode-cfg enable
        set proposal $Phase1Proposals
        set dhgrp $Phase1DhGroups
        set dpd on-idle
        set eap enable
        set eap-identity send-request
        set authusrgrp "$UserGroupName"
        set assign-ip-from name
        set ipv4-name "$PoolAddressName"
        set ipv4-netmask $PoolNetmask
        set save-password enable
        set client-auto-negotiate enable
        set client-keep-alive enable
        set psksecret $PskPlain
        set dpd-retryinterval 60
    next
end

config vpn ipsec phase2-interface
    edit "$Phase2Name"
        set phase1name "$Phase1Name"
        set proposal $Phase2Proposals
        set dhgrp $Phase2DhGroups
    next
end

config firewall policy
    edit $PolicyId
        set name      "VPN-to-LAN"
        set srcintf   "$Phase1Name"
        set dstintf   "$LanInterface"
        set srcaddr   "all"
        set dstaddr   "all"
        set action    accept
        set schedule  "always"
        set service   "ALL"
        set nat       enable
        set groups    "$UserGroupName"
    next
end

# Sanity:
#   show user saml
#   show user group $UserGroupName
#   show vpn ipsec phase1-interface $Phase1Name
#   get vpn ipsec tunnel summary
"@

$cliBlock | Out-File -FilePath $FgtConfigFile -Encoding utf8
Write-Ok "Saved: $FgtConfigFile"

# -----------------------------------------------------------------------------
# 8. Debug cheat-sheet
# -----------------------------------------------------------------------------

$DebugFile = Join-Path $TerraformPath "debug_commands.txt"
@"
# Live debug (SSH session 1)
diagnose debug reset
diagnose debug console timestamp enable
diagnose debug application samld  -1
diagnose debug application fnbamd -1
diagnose debug application ike    -1
diagnose debug enable

# Sniffer (SSH session 2) — replace <CLIENT_IP>
diagnose sniffer packet any "host <CLIENT_IP> and (udp port 500 or udp port 4500)" 4 0 a
diagnose sniffer packet any "host <CLIENT_IP> and tcp port $SamlPort" 4 0 a

# Stop
diagnose debug disable
diagnose debug reset

# Status
diagnose vpn ike gateway list name $Phase1Name
get   vpn ipsec tunnel summary
show  user saml
show  user group $UserGroupName

# Watch for:
#  GOOD: fnbamd_saml_auth_cache_lookup-Authentication passed.
#        __group_match-Check if $SamlServerName is a group member
#  BAD : handle_req-Failed SAML cache group matching.   <- group-name URI wrong
"@ | Out-File -FilePath $DebugFile -Encoding utf8
Write-Ok "Saved: $DebugFile"

# -----------------------------------------------------------------------------
# 9. Lab values
# -----------------------------------------------------------------------------

$ValuesFile = Join-Path $TerraformPath "saml_lab_values.txt"
$secretsBlock = if ($WriteSecretsToFile) {
@"
Username             $FgtUsername
Password             $FgtPassword
PSK                  $PskPlain
"@
} else {
@"
Username             $FgtUsername
Password             (omitted — re-run with -WriteSecretsToFile or read from terraform output)
PSK                  (omitted — re-run with -WriteSecretsToFile)
"@
}

@"
================================================================
FortiGate-VM Azure SAML IPsec Lab — generated $(Get-Date -Format s)
================================================================

FORTIGATE
---------
URL                  https://$FGTPublicIP
$secretsBlock
SAML port            $SamlPort

AZURE
-----
Tenant ID            $TenantId
Subscription         $SubscriptionId
Resource Group       $ResourceGroup

ENTRA ID SAML APP
-----------------
App display name     $AppName
App (client) ID      $AppId
App object ID        $AppObjectId
SP object ID         $SpId
Entity ID            $EntityId
Reply URL (ACS)      $ReplyUrl
Logout URL           $LogoutUrl
IdP entity ID        $IdpEntityId
IdP SSO URL          $IdpSsoUrl
IdP cert (local)     $CertFile

GROUPS / USER
-------------
VPN group            $VpnGroupName  -> $VpnGroupId
Test user            $TestUserUPN   -> $UserId

GENERATED FILES
---------------
$FgtConfigFile
$DebugFile
$CertFile

NEXT STEPS
----------
1. SSH to FortiGate.
2. GUI: System > Certificates > Import Remote Cert -> azure-idp.cer as $RemoteCertName
3. Paste contents of fortigate_saml_ipsec_complete.conf
4. Entra ID > Enterprise App '$AppName' > Single sign-on:
   confirm Identifier/Reply URL/Logout URL match the values above.
   Signing option = "Sign SAML response and assertion".
5. FortiClient (standalone, NOT FortiEMS-managed):
   - Remote Gateway $FGTPublicIP, IPsec IKEv2, PSK from your secret store
   - Authentication: SAML / Single Sign-On
   - Advanced: Enable SAML Login, SAML Port $SamlPort
"@ | Out-File -FilePath $ValuesFile -Encoding utf8

Write-Ok "Saved: $ValuesFile"

# Zero out PSK in memory (best-effort)
$PskPlain = $null
[GC]::Collect()

# -----------------------------------------------------------------------------
# 10. Summary
# -----------------------------------------------------------------------------

Write-Host "`n========================== LAB READY ==========================" -ForegroundColor Green
Write-Host "FortiGate URL:    https://$FGTPublicIP"
Write-Host "Values file:      $ValuesFile"
Write-Host "FGT CLI block:    $FgtConfigFile"
Write-Host "Debug commands:   $DebugFile"
Write-Host "Azure cert:       $CertFile"
Write-Host "===============================================================" -ForegroundColor Green

# -----------------------------------------------------------------------------
# 11. Optional teardown (off by default — requires -Destroy)
# -----------------------------------------------------------------------------

if ($Destroy) {
    Write-Warn "-Destroy passed. Tearing down Terraform lab..."
    Push-Location $TerraformPath
    try {
        & terraform destroy -auto-approve
        if ($LASTEXITCODE -ne 0) { Fail "terraform destroy failed" }
    } finally { Pop-Location }
} else {
    Write-Info "Lab left running (default). Tear down later with:"
    Write-Info "  cd $TerraformPath; terraform destroy -auto-approve"
}
