rule Godzilla_MemoryShell_NET
{
    strings:
        $a = "VirtualPathProviderMemoryShell" ascii
        $b = "GodzillaMemoryShellProject" ascii
        $c = "RegisterVirtualPathProviderInternal" ascii
        $d = "3c6e0b8a9c15224a" ascii
    condition:
        any of them
}
