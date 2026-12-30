# Restauration, étape 1 : contrôles (nom libre, place libre), dossier de la VM, disques VHDX dynamiques vides de la
# capacité d'origine (secteurs logiques / physiques d'origine). L'agent les écrit ensuite bloc par bloc.
if (Get-VM -Name $a.name -ErrorAction SilentlyContinue) { throw "une VM « $($a.name) » existe déjà sur $env:COMPUTERNAME" }
$root = $(if ($a.dest_dir) { $a.dest_dir } else { (Get-VMHost).VirtualMachinePath })
if (-not [System.IO.Path]::IsPathRooted($root)) { throw "dossier de destination : chemin absolu attendu ($root)" }
$dir = Join-Path $root $a.name
if (Test-Path -LiteralPath $dir) { throw "le dossier $dir existe déjà" }
$need = 0; foreach ($d in $a.disks) { $need += [int64]$d.allocated }
$drive = Get-PSDrive -Name ([System.IO.Path]::GetPathRoot($root).Substring(0, 1)) -ErrorAction SilentlyContinue
if ($drive -and $drive.Free -lt $need) { throw "place insuffisante sur $($drive.Name): ($([math]::Round($drive.Free / 1GB, 1)) Gio libres, $([math]::Round($need / 1GB, 1)) Gio de données)" }
New-Item -ItemType Directory -Path (Join-Path $dir 'Virtual Hard Disks') -Force | Out-Null
# marque : seuls les dossiers créés par kastel sont retirés en cas d'échec ou à la fin d'un test
Set-Content -LiteralPath (Join-Path $dir '.kastel-restauration') -Value ([string]$a.marker) -Encoding UTF8
$vhds = @(foreach ($d in $a.disks) {
  $p = Join-Path (Join-Path $dir 'Virtual Hard Disks') $d.file
  $nv = @{ Path = $p; SizeBytes = [uint64]$d.capacity; Dynamic = $true }
  if ($d.logical_sector) { $nv.LogicalSectorSizeBytes = [uint32]$d.logical_sector }
  if ($d.physical_sector) { $nv.PhysicalSectorSizeBytes = [uint32]$d.physical_sector }
  New-VHD @nv | Out-Null
  [ordered]@{ key = $d.key; path = $p } })
Out-Result ([ordered]@{ dir = $dir; vhds = $vhds; host = $env:COMPUTERNAME })
