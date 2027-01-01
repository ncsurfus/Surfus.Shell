using Surfus.Shell;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class ChannelStreamFaultPreservationTests
{
    [Fact]
    public async Task GracefulCompleteAfterFault_PreservesOriginalError()
    {
        using var stream = new ChannelStream();
        stream.Complete(new SshException("fault"));

        stream.Complete();

        var ex = await Assert.ThrowsAsync<SshException>(() =>
            stream.ReadAsync(new byte[1], 0, 1, CancellationToken.None)
        );
        Assert.Equal("fault", ex.Message);
    }
}
