# Restauration de fichiers dans une VM Linux par le service invité Hyper-V (Copy-VMFile, VMBus, sans réseau ni
# compte ; démon de copie de fichiers Hyper-V dans l'invité) : archive tar.gz extraite sur l'hôte (tar.exe de
# Windows), chaque fichier copié sous la destination. Mode ecraser : remplacé ; garder : un fichier existant est gardé
# et la copie prend le suffixe ; ignorer : un fichier existant est gardé, rien n'est copié (refus « existe déjà »
# du démon, 0x80070050).
$vm = Get-VM -Id $a.vm_id
if ($vm.State -ne 'Running') { throw "la VM $($vm.Name) n'est pas démarrée" }
$gsi = Get-VMIntegrationService -VM $vm | Where-Object { ($_.Id -split '\\')[-1] -eq '6C09BB55-D683-4DA0-8931-C9BF705F6480' }
if (-not $gsi.Enabled) { Enable-VMIntegrationService -VMIntegrationService $gsi }
$t = Join-Path $env:SystemRoot ('Temp\kastel-c-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $t -Force | Out-Null
$renamed = @(); $n = 0
try {
  & "$env:SystemRoot\System32\tar.exe" -xzf $a.zip -C $t
  if ($LASTEXITCODE -ne 0) { throw "extraction de l'archive : code $LASTEXITCODE" }
  $dest = ([string]$a.dest).TrimEnd('/')
  # Copy-VMFile vers Linux : le démon de l'invité (hv_fcopy_daemon, hv_fcopy_uio_daemon depuis Linux 6.10) écrit
  # « DestinationPath/<nom du fichier source> » : DestinationPath est un DOSSIER (« /chemin/ »), le nom vient du
  # fichier source (constaté sur le banc : « /srv/donnees/a.txt » → ouverture de /srv/donnees/a.txt/a.txt refusée).
  # Une copie renommée passe donc par un fichier source au nouveau nom.
  $ren = Join-Path $t '.kastel-renommes'
  $skipped = @()
  foreach ($f in @(Get-ChildItem -LiteralPath $t -Recurse -Force -File | Where-Object { -not $_.FullName.StartsWith($ren) })) {
    $rel = $f.FullName.Substring($t.Length + 1) -replace '\\', '/'
    $d = "$dest/$rel"
    $dir = ($d.Substring(0, $d.LastIndexOf('/'))) + '/'
    try {
      Copy-VMFile -VM $vm -SourcePath $f.FullName -DestinationPath $dir -FileSource Host -CreateFullPath -Force:($a.mode -eq 'ecraser') -ErrorAction Stop
    } catch {
      $m = "$($_.Exception.Message) $($_.Exception.HResult)"
      $exists = ($m -match '0x80070050|0x800700B7')   # « Le fichier existe » (constaté), « existe déjà »
      if ($a.mode -eq 'ecraser' -or -not $exists) { throw "Copy-VMFile $d : $($_.Exception.Message)" }
      if ($a.mode -eq 'ignorer') { $skipped += $d; continue }
      $d2 = $d + $a.suffix
      $sub = Join-Path $ren ([guid]::NewGuid().ToString('N'))
      New-Item -ItemType Directory -Path $sub -Force | Out-Null
      $src2 = Join-Path $sub ($f.Name + $a.suffix)
      Copy-Item -LiteralPath $f.FullName -Destination $src2
      Copy-VMFile -VM $vm -SourcePath $src2 -DestinationPath $dir -FileSource Host -CreateFullPath -ErrorAction Stop
      $renamed += $d2
    }
    $n++
  }
} finally { Remove-Item -LiteralPath $t -Recurse -Force -ErrorAction SilentlyContinue }
Out-Result ([ordered]@{ ok = $true; vm = $vm.Name; files = $n; renamed = $renamed; skipped = $skipped })
