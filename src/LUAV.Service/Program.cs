using LUAV.Service;

using Microsoft.Extensions.Hosting;

var builder = Host.CreateApplicationBuilder(args);
ServiceComposition.Configure(builder);
await builder.Build().RunAsync().ConfigureAwait(false);