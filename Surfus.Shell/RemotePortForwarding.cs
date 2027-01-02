using System;
using Surfus.Shell.Messages;

namespace Surfus.Shell
{
    internal static class RemotePortForwarding
    {
        internal static GlobalRequest CreateForwardRequest(string address, uint port) => CreateRequest("tcpip-forward", address, port);

        internal static GlobalRequest CreateCancelRequest(string address, uint port) =>
            CreateRequest("cancel-tcpip-forward", address, port);

        private static GlobalRequest CreateRequest(string requestType, string address, uint port)
        {
            var payload = new byte[address.GetStringSize() + 4];
            var writer = new SpanWriter(payload);
            writer.WriteString(address);
            writer.WriteUInt32(port);
            return new GlobalRequest(requestType, true, payload);
        }
    }
}
