// Credit to hanswolff https://gist.github.com/hanswolff/8809275

using System;
using System.Numerics;
using System.Security.Cryptography;

namespace Surfus.Shell.Crypto.AesCtr
{
    public class CounterModeCryptoTransform : ICryptoTransform
    {
        private readonly byte[] _counter;
        private readonly ICryptoTransform _counterEncryptor;
        private readonly SymmetricAlgorithm _symmetricAlgorithm;
        private byte[] _xorMask;
        private int _xorMaskIndex;

        // Valid keystream bytes in _xorMask; the array length is only reusable capacity.
        private int _xorMaskLength;

        internal CounterModeCryptoTransform(SymmetricAlgorithm symmetricAlgorithm, byte[] key, byte[] counter)
        {
            if (symmetricAlgorithm == null)
            {
                throw new ArgumentNullException(nameof(symmetricAlgorithm));
            }
            if (key == null)
            {
                throw new ArgumentNullException(nameof(key));
            }
            if (counter == null)
            {
                throw new ArgumentNullException(nameof(counter));
            }
            if (counter.Length != symmetricAlgorithm.BlockSize / 8)
            {
                throw new ArgumentException(
                    String.Format(
                        "Counter size must be same as block size (actual: {0}, expected: {1})",
                        counter.Length,
                        symmetricAlgorithm.BlockSize / 8
                    )
                );
            }

            _symmetricAlgorithm = symmetricAlgorithm;
            // Each transform advances its own counter; callers may reuse the same IV array for both directions.
            _counter = (byte[])counter.Clone();
            _xorMask = Array.Empty<byte>();
            _xorMaskIndex = 0;
            _xorMaskLength = 0;

            var zeroIv = new byte[_symmetricAlgorithm.BlockSize / 8];
            _counterEncryptor = symmetricAlgorithm.CreateEncryptor(key, zeroIv);
        }

        public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
        {
            var output = new byte[inputCount];
            TransformBlock(inputBuffer, inputOffset, inputCount, output, 0);
            return output;
        }

        public int TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
        {
            EnsureXorMask(inputCount);

            var i = 0;
            var vectorSize = Vector<byte>.Count;
            for (; i + vectorSize <= inputCount; i += vectorSize)
            {
                var inputVec = new Vector<byte>(inputBuffer, inputOffset + i);
                var maskVec = new Vector<byte>(_xorMask, _xorMaskIndex + i);
                (inputVec ^ maskVec).CopyTo(outputBuffer, outputOffset + i);
            }
            for (; i < inputCount; i++)
            {
                outputBuffer[outputOffset + i] = (byte)(inputBuffer[inputOffset + i] ^ _xorMask[_xorMaskIndex + i]);
            }

            _xorMaskIndex += inputCount;
            return inputCount;
        }

        private void EnsureXorMask(int needed)
        {
            var available = _xorMaskLength - _xorMaskIndex;
            if (available >= needed)
            {
                return;
            }

            var blockSize = InputBlockSize;
            var retained = available > 0 ? available : 0;
            var blocksNeeded = (needed - retained + blockSize - 1) / blockSize;
            var generatedLength = blocksNeeded * blockSize;
            var maskLength = retained + generatedLength;

            // Invalidate before mutating the buffer so a failed refill cannot replay stale bytes.
            var oldIndex = _xorMaskIndex;
            var oldMask = _xorMask;
            _xorMaskIndex = 0;
            _xorMaskLength = 0;

            var mask = oldMask.Length >= maskLength ? oldMask : new byte[maskLength];
            if (retained > 0)
            {
                Array.Copy(oldMask, oldIndex, mask, 0, retained);
            }
            for (var b = 0; b < blocksNeeded; b++)
            {
                Buffer.BlockCopy(_counter, 0, mask, retained + b * blockSize, blockSize);
                IncrementCounter();
            }
            _counterEncryptor.TransformBlock(mask, retained, generatedLength, mask, retained);
            if (!ReferenceEquals(mask, oldMask))
            {
                // Clear the old keystream before dropping its buffer.
                CryptographicOperations.ZeroMemory(oldMask);
                _xorMask = mask;
            }
            _xorMaskLength = maskLength;
        }

        private void IncrementCounter()
        {
            for (var i = _counter.Length - 1; i >= 0; i--)
            {
                if (++_counter[i] != 0)
                {
                    break;
                }
            }
        }

        public int InputBlockSize => _symmetricAlgorithm.BlockSize / 8;
        public int OutputBlockSize => _symmetricAlgorithm.BlockSize / 8;
        public bool CanTransformMultipleBlocks => true;
        public bool CanReuseTransform => false;

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(_xorMask);
            CryptographicOperations.ZeroMemory(_counter);
            _xorMask = Array.Empty<byte>();
            _xorMaskIndex = 0;
            _xorMaskLength = 0;
            _counterEncryptor?.Dispose();
        }
    }
}
