# kastel-hv-agent : en-tête commun des scripts PowerShell (Windows PowerShell 5.1, module Hyper-V et WMI
# root\virtualization\v2). Arguments : JSON dans la variable d'environnement KASTEL_ARGS ; résultat : une ligne
# « ##KASTEL## » + JSON sur la sortie standard ; erreur : message sur la sortie d'erreur, code 1.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
trap { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
$a = $env:KASTEL_ARGS | ConvertFrom-Json
$ns = 'root\virtualization\v2'
Import-Module Hyper-V -ErrorAction Stop

function Out-Result($o) { [Console]::Out.WriteLine('##KASTEL##' + ($o | ConvertTo-Json -Depth 10 -Compress)) }

function Wait-WmiJob($out, [string]$what) {
  if ($out.ReturnValue -eq 4096) {
    $job = [wmi]$out.Job
    while ($job.JobState -in 2, 3, 4) { Start-Sleep -Milliseconds 300; $job = [wmi]$out.Job }
    if ($job.JobState -ne 7) { throw "$what : $($job.ErrorDescription) (code $($job.ErrorCode))" }
  } elseif ($out.ReturnValue -ne 0) { throw "$what : code de retour WMI $($out.ReturnValue)" }
}

# Identifiants des services d'intégration (suffixe de l'Id, indépendant de la langue de Windows)
$IC = @{ '84EAAE65-2F2E-45F5-9BB5-0E857DC8EB47' = 'heartbeat'; '2A34B1C2-FD73-4043-8A5B-DD2159BC743F' = 'kvp';
         '35FA2E29-EA23-4236-96AE-3A6EBACBA440' = 'vss'; '9F8233AC-BE49-4C79-8EE3-E7E1985B2077' = 'shutdown';
         '2497F4DE-E9FA-4204-80E4-4B75C46419C0' = 'timesync'; '6C09BB55-D683-4DA0-8931-C9BF705F6480' = 'guest_service' }

function Get-KVm($vm) {
  $disks = @(Get-VMHardDiskDrive -VM $vm | ForEach-Object {
    [ordered]@{ controller_type = [string]$_.ControllerType; controller_number = $_.ControllerNumber;
      controller_location = $_.ControllerLocation; path = $_.Path; id = $_.Id } })
  $nics = @(Get-VMNetworkAdapter -VM $vm | ForEach-Object {
    $vl = Get-VMNetworkAdapterVlan -VMNetworkAdapter $_
    [ordered]@{ name = $_.Name; switch = $_.SwitchName; mac = $_.MacAddress; dynamic_mac = [bool]$_.DynamicMacAddressEnabled;
      vlan = $(if ([string]$vl.OperationMode -eq 'Access') { [int]$vl.AccessVlanId } else { $null }); ips = @($_.IPAddresses) } })
  $fw = $null
  if ($vm.Generation -eq 2) {
    $f = Get-VMFirmware -VM $vm
    $fw = [ordered]@{ secure_boot = [string]$f.SecureBoot; template = [string]$f.SecureBootTemplate }
  }
  $tpm = $false
  try { $tpm = [bool](Get-VMSecurity -VM $vm).TpmEnabled } catch { }
  $ics = @(Get-VMIntegrationService -VM $vm | ForEach-Object {
    $k = ($_.Id -split '\\')[-1]
    [ordered]@{ key = $(if ($IC.ContainsKey($k)) { $IC[$k] } else { $k }); name = $_.Name; enabled = [bool]$_.Enabled;
      status = [string]$_.PrimaryStatusDescription } })
  [ordered]@{ id = $vm.VMId.ToString(); name = $vm.Name; state = [string]$vm.State; generation = $vm.Generation;
    version = [string]$vm.Version; cpu = $vm.ProcessorCount; memory_startup = $vm.MemoryStartup;
    dynamic_memory = [bool]$vm.DynamicMemoryEnabled; memory_min = $vm.MemoryMinimum; memory_max = $vm.MemoryMaximum;
    notes = [string]$vm.Notes; path = $vm.Path; clustered = [bool]$vm.IsClustered; heartbeat = [string]$vm.Heartbeat;
    checkpoint_type = [string]$vm.CheckpointType; uptime_s = [int64]$vm.Uptime.TotalSeconds; host = $env:COMPUTERNAME;
    disks = $disks; nics = $nics; firmware = $fw; tpm = $tpm; integration = $ics }
}
