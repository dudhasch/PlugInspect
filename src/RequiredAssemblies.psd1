# The NuGet packages PlugInspect loads, pinned to exact versions and to the SHA-512 that
# nuget.org publishes for each package file. This is the only place they are set:
# src/Engine/Assemblies.ps1 restores and verifies them, CI uses the same code.
# Both are pure managed assemblies; they parse text and run nothing from the scanned files.
# Pin a version only once it has been published for at least 30 days.
@{
    # JavaScript parser (ESTree AST).
    Acornima   = @{
        Version = '1.9.2'
        Sha512  = 'tWqk9bdhwcFWfkTyBZUYC17P5Sj46LbP0/RZLyfSFTqavgFa4cTRCYOUWRHSXeT+GRQedzcdUr4QphSSskQlhQ=='
        Dll     = 'Acornima.dll'
    }
    # YAML parser, used for the headers of .md files (parser events only).
    YamlDotNet = @{
        Version = '18.1.0'
        Sha512  = 'uexuIxt7kIGaWlp+Kj5VTtEAEiBflxLokLafpX9XDQKb2jaTddiolLlHbFcXZrmFxe6va0dLrpu51HtZQnSrzg=='
        Dll     = 'YamlDotNet.dll'
    }
}
