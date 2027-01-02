namespace Surfus.Shell.Messages
{
    internal readonly record struct GlobalRequestReply(bool Success, byte[] Payload);
}
