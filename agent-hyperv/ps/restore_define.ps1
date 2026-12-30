# Restauration, étape 2 : la VM est recréée autour des disques écrits (génération, processeurs, mémoire,
# contrôleurs et emplacements des disques, cartes réseau et commutateurs, VLAN, démarrage sécurisé, ordre de
# démarrage), puis rendue hautement disponible si demandé, démarrée si demandé.
$c = $a.vm
$mem = [int64]$c.memory_startup
$vm = New-VM -Name $a.name -Generation ([int16]$c.generation) -MemoryStartupBytes $mem -Path (Split-Path -Parent $a.dir) -NoVHD
try {
  if ($a.version_keep -and $c.version) { } # version de configuration : celle de l'hôte cible (New-VM)
  Set-VMProcessor -VM $vm -Count ([int64]$c.cpu)
  if ($c.dynamic_memory) { Set-VMMemory -VM $vm -DynamicMemoryEnabled $true -MinimumBytes ([int64]$c.memory_min) -MaximumBytes ([int64]$c.memory_max) -StartupBytes $mem }
  else { Set-VMMemory -VM $vm -DynamicMemoryEnabled $false }
  $notes = [string]$a.notes
  Set-VM -VM $vm -Notes $notes -AutomaticCheckpointsEnabled $false
  Get-VMNetworkAdapter -VM $vm | Remove-VMNetworkAdapter
  $sw = @(Get-VMSwitch | ForEach-Object { $_.Name })
  $nicsOut = @()
  foreach ($n in @($a.nics)) {
    $p = @{ VM = $vm; Name = $(if ($n.name) { $n.name } else { 'Carte réseau' }) }
    $target = $n.switch
    if ($target -and ($sw -contains $target)) { $p.SwitchName = $target }
    if ($a.keep_mac -and $n.mac -and -not $n.dynamic_mac) { $p.StaticMacAddress = $n.mac }
    $na = Add-VMNetworkAdapter @p -Passthru
    if ($n.vlan) { Set-VMNetworkAdapterVlan -VMNetworkAdapter $na -Access -VlanId ([int]$n.vlan) }
    $nicsOut += [ordered]@{ name = $na.Name; switch = $na.SwitchName; wanted = $target }
  }
  # contrôleurs SCSI supplémentaires (génération 2 : un contrôleur est créé avec la VM)
  $scsiNeed = 0
  foreach ($d in @($a.disks)) { if ($d.controller_type -eq 'SCSI') { $scsiNeed = [math]::Max($scsiNeed, [int]$d.controller_number + 1) } }
  $have = @(Get-VMScsiController -VM $vm).Count
  for ($i = $have; $i -lt $scsiNeed; $i++) { Add-VMScsiController -VM $vm }
  $boot = $null
  foreach ($d in @($a.disks | Sort-Object { [int]$_.controller_number }, { [int]$_.controller_location })) {
    $hd = Add-VMHardDiskDrive -VM $vm -ControllerType $d.controller_type -ControllerNumber ([int]$d.controller_number) -ControllerLocation ([int]$d.controller_location) -Path $d.path -Passthru
    if (-not $boot) { $boot = $hd }
  }
  if ([int]$c.generation -eq 2) {
    $fw = @{ VM = $vm }
    # démarrage sécurisé et modèle de la VM d'origine (hv_firmware ; « firmware » ne vaut que efi / bios)
    $f = $c.hv_firmware
    if ($f -and [string]$f.secure_boot -eq 'Off') { $fw.EnableSecureBoot = 'Off' }
    elseif ($f -and $f.template) { $fw.EnableSecureBoot = 'On'; $fw.SecureBootTemplate = [string]$f.template }
    if ($boot) { $fw.FirstBootDevice = $boot }
    Set-VMFirmware @fw
  }
  $ha = $null
  if ($a.cluster_ha) {
    Import-Module FailoverClusters -ErrorAction Stop
    $ha = (Add-ClusterVirtualMachineRole -VMName $a.name -ErrorAction Stop).Name
  }
  if ($a.power_on) { Start-VM -VM $vm }
  $vm = Get-VM -Id $vm.VMId
  Out-Result ([ordered]@{ vm_id = $vm.VMId.ToString(); name = $vm.Name; state = [string]$vm.State; host = $env:COMPUTERNAME;
    path = $a.dir; nics = $nicsOut; cluster_role = $ha })
} catch {
  $e = $_.Exception.Message
  try { Remove-VM -VM $vm -Force } catch { }
  throw $e
}
