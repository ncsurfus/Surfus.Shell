using System.Numerics;
using System.Reflection;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Surfus.Shell.KeyExchange;
using Surfus.Shell.KeyExchange.DiffieHellman;
using Surfus.Shell.Messages.KeyExchange;

namespace Surfus.Shell.Tests
{
    [TestClass]
    public class DiffieHellmanExponentTests
    {
        [TestMethod]
        public void DiffieHellmanPrivateExponentIsLarge()
        {
            var client = new SshClient("example.test");
            var result = new KexInitExchangeResult(new KexInit(), new KexInit());
            var kex = new DiffieHellmanGroup14Sha256(client, result);
            var flags = BindingFlags.Instance | BindingFlags.NonPublic;
            var x = typeof(DiffieHellmanKeyExchange).GetProperty("X", flags)!.GetValue(kex)!;
            var value = (BigInteger)x.GetType().GetProperty("BigInteger", flags)!.GetValue(x)!;
            Assert.IsTrue(value > (BigInteger.One << 128), $"x was only {value.GetBitLength()} bits");
        }
    }
}
