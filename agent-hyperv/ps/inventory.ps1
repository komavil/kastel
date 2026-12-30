# Inventaire de l'hôte : nom, cluster de basculement éventuel (volumes partagés de cluster), commutateurs, VM.
$cluster = $null; $csv = @()
try {
  $c = Get-CimInstance -Namespace root\MSCluster -ClassName MSCluster_Cluster -ErrorAction Stop
  $cluster = $c.Name
  $csv = @(Get-CimInstance -Namespace root\MSCluster -ClassName MSCluster_ClusterSharedVolume -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
} catch { }
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$h = Get-VMHost
Out-Result ([ordered]@{ host = $env:COMPUTERNAME; domain = $cs.Domain; part_of_domain = [bool]$cs.PartOfDomain;
  cluster = $cluster; csv = $csv; os = $os.Caption; build = $os.BuildNumber; vm_path = $h.VirtualMachinePath;
  vhd_path = $h.VirtualHardDiskPath; logical_processors = $h.LogicalProcessorCount; memory = [int64]$cs.TotalPhysicalMemory;
  switches = @(Get-VMSwitch | ForEach-Object { [ordered]@{ name = $_.Name; type = [string]$_.SwitchType } });
  vms = @(Get-VM | ForEach-Object { Get-KVm $_ }) })
