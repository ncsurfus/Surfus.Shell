using System.Collections.Immutable;
using System.Linq;
using System.Reflection;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Surfus.Shell.Tests
{
    [TestClass]
    public class HandlerDeregistrationTests
    {
        [TestMethod]
        public void DeregisterMessageHandlerRemovesNonFirstHandler()
        {
            var client = new SshClient("example.test");
            var first = client.RegisterMessageHandler(_ => true);
            var second = client.RegisterMessageHandler(_ => true);
            var third = client.RegisterMessageHandler(_ => true);

            client.DeregisterMessageHandler(second);

            var field = typeof(SshClient).GetField("_handlers", BindingFlags.Instance | BindingFlags.NonPublic)!;
            var handlers = (ImmutableList<Handler>)field.GetValue(client)!;
            Assert.AreEqual(2, handlers.Count);
            Assert.IsFalse(handlers.Any(h => h.Channel.Reader == second));
            Assert.IsTrue(handlers.Any(h => h.Channel.Reader == first));
            Assert.IsTrue(handlers.Any(h => h.Channel.Reader == third));
        }
    }
}
