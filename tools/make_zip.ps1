# Build deliverable.zip: every git-tracked file + the deliverables folder.
# Excludes by construction: .env (secrets), the 500MB KB (rebuild scripts +
# sample slice ARE tracked), .venv, out/, raw crawl.
# usage: powershell -File tools\make_zip.ps1
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)

$zip = 'deliverable.zip'
Remove-Item $zip -ErrorAction SilentlyContinue

# 1) all tracked files at HEAD (source of truth, tests, docs, challenge pkg)
git archive --format=zip -o $zip HEAD

# 2) + untracked extras (e.g. the UI mockup screenshot, regenerated outputs
#    after the last commit). Tracked+committed files are already in the
#    archive; only files missing from it get added.
$tracked = git ls-files
$extras = @()
if (Test-Path deliverables) {
    $extras += Get-ChildItem deliverables -Recurse -File | Where-Object {
        $rel = $_.FullName.Substring($PWD.Path.Length + 1).Replace('\','/')
        $tracked -notcontains $rel }
}
if (Test-Path chatbot-mockup.png) {
    if ($tracked -notcontains 'chatbot-mockup.png') {
        $extras += Get-Item chatbot-mockup.png }
}
if (Test-Path deliverable_history.bundle) {
    $extras += Get-Item deliverable_history.bundle }
if ($extras.Count -gt 0) {
  $exe = (Get-Command 7z -ErrorAction SilentlyContinue)
  if ($exe) {
      $lst = Join-Path $env:TEMP 'zip_extras.txt'
      $extras | ForEach-Object { $_.FullName.Substring($PWD.Path.Length + 1) } |
          Set-Content -Encoding ascii $lst
      & 7z a -tzip $zip ("@{0}" -f $lst) | Select-Object -Last 2
  } else {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = [System.IO.Compression.ZipFile]::Open((Resolve-Path $zip), 'Update')
    foreach ($f in $extras) {
        $rel = $f.FullName.Substring($PWD.Path.Length + 1).Replace('\','/')
        if (-not ($z.Entries | Where-Object FullName -eq $rel)) {
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $z, $f.FullName, $rel) | Out-Null
        }
    }
    $z.Dispose()
  }
}
$size = (Get-Item $zip).Length / 1MB
$count = ([System.IO.Compression.ZipFile]::OpenRead((Resolve-Path $zip))).Entries.Count
"deliverable.zip : {0:N1} MB, {1} entries" -f $size, $count
