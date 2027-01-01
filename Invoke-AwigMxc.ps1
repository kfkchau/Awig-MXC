#requires -Version 7.4
[CmdletBinding(DefaultParameterSetName='Local')]
param(
    [switch]$Demo,
    [switch]$DemoCore,
    [Parameter(Mandatory,ParameterSetName='Local')][string]$Executor,
    [Parameter(Mandatory,ParameterSetName='Temporary')][switch]$TemporaryMxc,
    [string]$Python = 'python',
    [string]$OutputFile
)
$ErrorActionPreference = 'Stop'
$lock = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'dependencies.lock.json') -Raw | ConvertFrom-Json
if ([bool]$Demo -eq [bool]$DemoCore) {throw 'Choose -Demo or -DemoCore'}
$trialFlag = if ($Demo) {'--demo'} else {'--demo-core'}
function Invoke-VerifiedTrial([string]$Path) {
    $params = @('-I','-B',(Join-Path $PSScriptRoot 'awig_mxc.py'),$trialFlag,'--executor',$Path)
    if ($OutputFile) {$params += @('--output',$OutputFile)}
    & $Python @params
    if ($LASTEXITCODE -ne 0) {throw "Awig-MXC validation exited with $LASTEXITCODE"}
}
if ($PSCmdlet.ParameterSetName -eq 'Local') {
    Invoke-VerifiedTrial $Executor
    return
}
if (-not $TemporaryMxc) {throw 'Temporary MXC download was not selected'}
$url = $lock.mxc.asset
$start = 547760959L
$compressed = 4720893
$end = $start + $compressed + 4096
$client = [System.Net.Http.HttpClient]::new()
$req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $url)
$req.Headers.Range = [System.Net.Http.Headers.RangeHeaderValue]::new($start,$end)
$req.Headers.UserAgent.ParseAdd('AwigLab/1.0')
try {
    $response = $client.SendAsync($req,[System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
    $range = $response.Content.Headers.ContentRange
    if ([int]$response.StatusCode -ne 206 -or $range.From -ne $start -or
        $range.To -ne $end -or $range.Length -ne 552713152) {throw 'Partial transfer unavailable'}
    $raw = [byte[]]::new($end-$start+1)
    $response.Content.ReadAsStream().ReadExactly($raw)
} finally {
    if ($response) { $response.Dispose() }
    $req.Dispose()
    $client.Dispose()
}
$n = [BitConverter]::ToUInt16($raw,26)
$payload = 30+$n+[BitConverter]::ToUInt16($raw,28)
if ([BitConverter]::ToUInt32($raw,0) -ne 0x04034b50 -or $payload -gt 4096 -or
    [Text.Encoding]::UTF8.GetString($raw,30,$n) -cne 'x64/wxc-exec.exe' -or
    [BitConverter]::ToUInt16($raw,8) -ne 8) {throw 'Different archive layout'}
$stream = [IO.MemoryStream]::new($raw,$payload,$compressed,$false)
$inflate = [IO.Compression.DeflateStream]::new($stream,[IO.Compression.CompressionMode]::Decompress)
try {
    $bytes = [byte[]]::new(13368168)
    $inflate.ReadExactly($bytes)
    if ($inflate.ReadByte() -ne -1) {throw 'Different executable size'}
} finally { $inflate.Dispose() }
$dir = [IO.Directory]::CreateTempSubdirectory('awig-mxc-')
$exe = Join-Path $dir.FullName 'wxc-exec.exe'
try {
    $stream = [IO.File]::Open($exe,[IO.FileMode]::CreateNew)
    try {$stream.Write($bytes,0,$bytes.Length)} finally {$stream.Dispose()}
    Invoke-VerifiedTrial $exe
} finally {
    [IO.File]::Delete($exe)
    [IO.Directory]::Delete($dir.FullName,$false)
}
