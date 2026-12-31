using Microsoft.VisualStudio.TestTools.UnitTesting;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests
{
    [TestClass]
    public class HostKeyVerificationTests
    {
        [TestMethod]
        public void HostKeyVerificationIsRequired()
        {
            var client = new SshClient("example.test");
            var hostKey = new byte[] { 1, 2, 3 };

            Assert.ThrowsException<SshException>(() => client.ValidateHostKey(hostKey));

            client.HostKeyCallback = _ => false;
            Assert.ThrowsException<SshException>(() => client.ValidateHostKey(hostKey));

            client.HostKeyCallback = _ => true;
            client.ValidateHostKey(hostKey);
            CollectionAssert.AreEqual(hostKey, client.ConnectionInfo.ServerCertificate);
        }
    }
}
