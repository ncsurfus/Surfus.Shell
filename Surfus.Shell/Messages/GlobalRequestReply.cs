namespace Surfus.Shell
{
    internal readonly record struct GlobalRequestReply(bool Success, byte[] Payload);
}
