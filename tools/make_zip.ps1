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

# 2) + generated deliverable outputs (untracked until committed; add anyway
#    so the zip is complete even if you regenerate after the last commit)
$tmp = 'build_zip_stage'
Remove-Item $tmp -Recurse -ErrorAction SilentlyContinue
New-Item -ItemType Directory $tmp | Out-Null
Copy-Item -Recurse deliverables "$tmp\deliverables"
if (Test-Path chatbot-mockup.png) {
    Copy-Item chatbot-mockup.png "$tmp\chatbot-mockup.png"
}
$exe = (Get-Command 7z -ErrorAction SilentlyContinue)
if ($exe) {
    & 7z a -tzip $zip "$tmp\*" | Select-Object -Last 2
} else {
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $z = [System.IO.Compression.ZipFile]::Open((Resolve-Path $zip), 'Update')
  Get-ChildItem $tmp -Recurse -File | ForEach-Object {
      $rel = $_.FullName.Substring((Resolve-Path $tmp).Path.Length + 1)
      [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
          $z, $_.FullName, $rel.Replace('\','/')) | Out-Null
  }
  $z.Dispose()
}
Remove-Item $tmp -Recurse -Force
$size = (Get-Item $zip).Length / 1MB
$count = ([System.IO.Compression.ZipFile]::OpenRead((Resolve-Path $zip))).Entries.Count
"deliverable.zip : {0:N1} MB, {1} entries" -f $size, $count
