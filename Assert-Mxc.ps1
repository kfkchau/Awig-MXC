param([Parameter(Mandatory)][string]$Executor)
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path -LiteralPath $Executor).Path
$expected = '99D697F3A29B16432ED6E53B339302ACB554CF7750526A9815416E4311BC1BB5'
if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -cne $expected) {throw 'Wrong executor build'}
$signature = Get-AuthenticodeSignature -LiteralPath $exe
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'CN=Microsoft Corporation,') {
    throw 'Expected valid Microsoft signature'
}
$probe = & $exe --probe | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $probe.tier -ne 'base-container' -or
    $probe.needsDaclAugmentation -ne $false -or $probe.warnings.Count -ne 0 -or
    $probe.probes.baseContainerSupportsDenyPaths -ne $true) {
    throw 'No eligible native backend. Host settings left unchanged.'
}
[Console]::Error.WriteLine('PASS Microsoft signature, reviewed binary, native backend, no host permission preparation')
