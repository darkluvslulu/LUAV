# M5 static inspection benchmark (BenchmarkDotNet ShortRun, 2026-12-16, this development machine)

SHA rows hash 32 MB in memory: SHA-256 ≈505 MB/s, SHA-512 ≈560 MB/s. VerifySignature: dotnet.exe, cache-only revocation.
InspectSmallPe: full pipeline on a generated 3 KB PE (open, hash, parse, signature, rules, stability check).

```

BenchmarkDotNet v0.15.8, Windows 11 (10.0.26300.10248)
Intel Core i9-10900K CPU 3.70GHz, 1 CPU, 20 logical and 10 physical cores
.NET SDK 10.0.404
  [Host]   : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3
  ShortRun : .NET 10.0.15 (10.0.15, 10.0.1526.53008), X64 RyuJIT x86-64-v3

Job=ShortRun  IterationCount=3  LaunchCount=1  
WarmupCount=3  

```
| Method          | Mean          | Error         | StdDev      | Gen0   | Allocated |
|---------------- |--------------:|--------------:|------------:|-------:|----------:|
| Sha256_32MB     | 63,354.887 μs | 1,920.4477 μs | 105.2662 μs |      - |      56 B |
| Sha512_32MB     | 57,141.652 μs |   424.9349 μs |  23.2921 μs |      - |      88 B |
| PeParse         |      5.428 μs |     0.2863 μs |   0.0157 μs | 0.4654 |    4904 B |
| VerifySignature |  4,646.206 μs |   457.8311 μs |  25.0953 μs |      - |     975 B |
| InspectSmallPe  |  3,977.304 μs | 2,946.9093 μs | 161.5300 μs |      - |   15324 B |
