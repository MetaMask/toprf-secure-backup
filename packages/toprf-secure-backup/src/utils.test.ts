import type { JSONRPCError } from '@metamask/auth-network-utils';
import { toSnakeCaseKeys, uint8ArrayToHex } from '@metamask/auth-network-utils';
import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 as keccak256 } from '@noble/hashes/sha3';
import BN from 'bn.js';

import { JsonRpcErrorCodes } from './constants';
import { TOPRFError, TOPRFErrorCode } from './errors';
import type { ToprfEvalJRPCResponse } from './jrpcInterfaces';
import { createKeyChangeRequestParams } from './storeSharesRequest';
import {
  checkRateLimitErrors,
  checkAuthTokenErrors,
  createKeyChangeProof,
  generateShareImportItems,
  getMaxRateLimitError,
  extractRateLimitErrorFromResults,
  getTOPRFError,
  parseJsonRpcError,
} from './utils';

describe('checkRateLimitErrors', () => {
  it('should return undefined for an empty array', () => {
    expect(checkRateLimitErrors([])).toBeUndefined();
  });

  it('should compare rate limit errors and return the one with the longest remaining time', () => {
    const error1 = {
      remainingTime: 60,
      message: 'Rate limit exceeded',
      lockTime: 60,
      guessCount: 4,
    };

    const error2 = {
      remainingTime: 300,
      message: 'Rate limit exceeded',
      lockTime: 300,
      guessCount: 5,
    };

    const maxError = getMaxRateLimitError(error1, error2);
    expect(maxError).toStrictEqual(error2);

    const error3 = {
      remainingTime: 30,
      message: 'Rate limit exceeded',
      lockTime: 30,
      guessCount: 3,
    };

    const maxError2 = getMaxRateLimitError(error1, error3);
    expect(maxError2).toStrictEqual(error1);
  });

  it('should return undefined if no rate limit errors are found', () => {
    const results = [
      { result: 'success' },
      { error: { code: -32000, message: 'Internal error' } },
    ];

    expect(checkRateLimitErrors(results)).toBeUndefined();
  });

  it('should return undefined if rate limit errors have incorrect property types', () => {
    const results = [
      {
        error: {
          code: -32602,
          message: 'Rate limit exceeded',
          data: {
            message: 123, // Wrong type - should be string
            remaining_time: 300,
          },
        },
      },
      {
        error: {
          code: -32602,
          message: 'Rate limit exceeded',
          data: {
            message: 'Too many requests',
            remaining_time: '300', // Wrong type - should be number
          },
        },
      },
    ];

    expect(checkRateLimitErrors(results)).toBeUndefined();
  });

  it('should return rate limit details if a single rate limit error is found', () => {
    const results = [
      { result: 'success' },
      {
        error: {
          code: -32602,
          message: 'Rate limit exceeded',
          data: {
            message: 'Too many requests',
            remaining_time: 300,
            lock_time: 60,
            guess_count: 5,
          },
        },
      },
    ];

    const expected = {
      message: 'Too many requests',
      remainingTime: 300,
      lockTime: 60,
      guessCount: 5,
    };

    expect(checkRateLimitErrors(results)).toStrictEqual(expected);
  });

  it('should return the rate limit with the longest remaining time among multiple rate limits', () => {
    const results = [
      {
        error: {
          code: -32602,
          message: 'Rate limit exceeded',
          data: {
            message: 'Too many requests',
            remaining_time: 300,
            lock_time: 60,
            guess_count: 5,
          },
        },
      },
      {
        error: {
          code: -32602,
          message: 'Rate limit exceeded',
          data: {
            message: 'Too many requests',
            remaining_time: 600, // Longer time
            lock_time: 120,
            guess_count: 6,
          },
        },
      },
    ];

    const expected = {
      message: 'Too many requests',
      remainingTime: 600,
      lockTime: 120,
      guessCount: 6,
    };

    expect(checkRateLimitErrors(results)).toStrictEqual(expected);
  });

  it('should correctly extract rate limit details from a JSON-RPC response', () => {
    const toprfEvalResponses: ToprfEvalJRPCResponse[] = Array(4)
      .fill(0)
      .map((_, i) => ({
        jsonrpc: '2.0',
        id: 1,
        result: {
          blindedOutputX: 'abc',
          blindedOutputY: 'def',
          nodeIndex: i + 1,
          keyShareIndex: 1,
          pubKey: `pubKey${i}`,
          guessCount: 1,
          lockTimeSeconds: 0,
        },
      }));

    expect(
      extractRateLimitErrorFromResults(toprfEvalResponses),
    ).toBeUndefined();

    const toprfEvalResponsesWithRateLimit: ToprfEvalJRPCResponse[] = Array(4)
      .fill(0)
      .map((_, i) => ({
        jsonrpc: '2.0',
        id: 1,
        result: {
          blindedOutputX: 'abc',
          blindedOutputY: 'def',
          nodeIndex: i + 1,
          keyShareIndex: 1,
          pubKey: `pubKey${i}`,
          guessCount: 3,
          lockTimeSeconds: 30,
        },
      }));

    const rateLimitDetails = extractRateLimitErrorFromResults(
      toprfEvalResponsesWithRateLimit,
    );
    expect(rateLimitDetails).toBeDefined();
    expect(rateLimitDetails?.remainingTime).toBe(30);
    expect(rateLimitDetails?.guessCount).toBe(3);
    expect(rateLimitDetails?.lockTime).toBe(30);
  });

  it('should handle mixed error types', () => {
    const results = [
      { result: 'success' },
      { error: { code: -32000, message: 'Internal error' } },
      {
        error: {
          code: -32602,
          message: 'Rate limit exceeded',
          data: {
            message: 'Too many requests',
            remaining_time: 300,
            lock_time: 300,
            guess_count: 5,
          },
        },
      },
    ];

    const expected = {
      message: 'Too many requests',
      remainingTime: 300,
      lockTime: 300,
      guessCount: 5,
    };

    expect(checkRateLimitErrors(results)).toStrictEqual(expected);
  });
});

describe('checkAuthTokenErrors', () => {
  it('should return undefined for an empty array', () => {
    expect(checkAuthTokenErrors([])).toBeUndefined();
  });

  it('should return undefined if no auth token errors are found', () => {
    const results = [
      { result: 'success' },
      { error: { code: -32000, message: 'Internal error' } },
    ];

    expect(checkAuthTokenErrors(results)).toBeUndefined();
  });

  it('should return undefined for rate limit errors', () => {
    const results = [
      {
        error: {
          code: -32602,
          message: 'Rate limit exceeded',
          data: {
            message: 'Too many requests',
            remaining_time: 300,
          },
        },
      },
    ];

    expect(checkAuthTokenErrors(results)).toBeUndefined();
  });

  it('should return error if a single auth token expired error is found', () => {
    const results = [
      { result: 'success' },
      {
        error: {
          code: JsonRpcErrorCodes.ErrorCodeInvalidParams,
          message: 'Auth token expired',
        },
      },
    ];

    const error = checkAuthTokenErrors(results);
    expect(error).toBeDefined();
    expect(error?.code).toBe(TOPRFErrorCode.AuthTokenExpired);
  });

  it('should return error if auth token expired error is found (case insensitive)', () => {
    const results = [
      {
        error: {
          code: JsonRpcErrorCodes.ErrorCodeInvalidParams,
          message: 'Error: Invalid auth token: AUTH TOKEN EXPIRED.',
        },
      },
    ];

    const error = checkAuthTokenErrors(results);
    expect(error).toBeDefined();
    expect(error?.code).toBe(TOPRFErrorCode.AuthTokenExpired);
  });

  it('should return error if multiple auth token expired errors are found', () => {
    const results = [
      {
        error: {
          code: JsonRpcErrorCodes.ErrorCodeInvalidParams,
          message: 'Auth token expired',
        },
      },
      {
        error: {
          code: JsonRpcErrorCodes.ErrorCodeInvalidParams,
          message: 'Invalid auth token: auth token expired',
        },
      },
    ];

    const error = checkAuthTokenErrors(results);
    expect(error).toBeDefined();
    expect(error?.code).toBe(TOPRFErrorCode.AuthTokenExpired);
  });

  it('should return error for invalid auth token errors', () => {
    const results = [
      {
        error: {
          code: JsonRpcErrorCodes.ErrorCodeInvalidParams,
          message: 'Invalid auth token',
        },
      },
    ];

    const error = checkAuthTokenErrors(results);
    expect(error).toBeDefined();
    expect(error?.code).toBe(TOPRFErrorCode.InvalidAuthToken);
  });

  it('should return undefined when auth token expired appears but with wrong error code', () => {
    const results = [
      {
        error: {
          code: -32000, // Wrong error code
          message: 'Auth token expired',
        },
      },
    ];

    expect(checkAuthTokenErrors(results)).toBeUndefined();
  });

  it('should return first auth token error when multiple types are present', () => {
    const results = [
      {
        error: {
          code: JsonRpcErrorCodes.ErrorCodeInvalidParams,
          message: 'Invalid auth token',
        },
      },
      {
        error: {
          code: JsonRpcErrorCodes.ErrorCodeInvalidParams,
          message: 'Auth token expired',
        },
      },
    ];

    const error = checkAuthTokenErrors(results);
    expect(error).toBeDefined();
    // Should return the first auth token error found (invalid in this case)
    expect(error?.code).toBe(TOPRFErrorCode.InvalidAuthToken);
  });

  describe('parseJsonRpcError', () => {
    it('should parse "Invalid auth tokens" message correctly', () => {
      const rpcError: JSONRPCError = {
        code: JsonRpcErrorCodes.ErrorCodeInvalidParams,
        message: 'Invalid auth token',
      };
      const parsedError = parseJsonRpcError(rpcError);
      expect(parsedError).toBeInstanceOf(TOPRFError);
      expect(parsedError.code).toBe(TOPRFErrorCode.InvalidAuthToken);
      expect(parsedError.message).toContain('Invalid auth token');
    });

    it('should parse "Auth token expired" message correctly', () => {
      const rpcError: JSONRPCError = {
        code: JsonRpcErrorCodes.ErrorCodeInvalidParams, // -32602
        message: 'Auth token expired.',
      };
      const expectedError = TOPRFError.authTokenExpired();
      const parsedError = parseJsonRpcError(rpcError);
      expect(parsedError).toBeInstanceOf(TOPRFError);
      expect(parsedError.code).toBe(expectedError.code);
      expect(parsedError.message).toContain('Auth token expired');
    });

    it('should prioritize "Auth token expired" over "Invalid auth token"', () => {
      const rpcError: JSONRPCError = {
        code: JsonRpcErrorCodes.ErrorCodeInvalidParams,
        message: 'Error: Invalid auth token: auth token expired.',
      };
      const expectedError = TOPRFError.authTokenExpired(); // Expect expired error
      const parsedError = parseJsonRpcError(rpcError);
      expect(parsedError).toBeInstanceOf(TOPRFError);
      expect(parsedError.code).toBe(expectedError.code);
      expect(parsedError.message).toContain('Auth token expired');
    });

    it('should parse InvalidParams error without data as JsonRpcError', () => {
      const rpcError: JSONRPCError = {
        code: JsonRpcErrorCodes.ErrorCodeInvalidParams,
        message: 'Insufficient share import items: got 3, expected 4',
      };
      const parsedError = parseJsonRpcError(rpcError);
      expect(parsedError).toBeInstanceOf(TOPRFError);
      expect(parsedError.code).toBe(TOPRFErrorCode.JsonRpcError);
      expect(parsedError.message).toContain('Insufficient share import items');
    });

    it('should parse InvalidParams error with string data as JsonRpcError', () => {
      const rpcError: JSONRPCError = {
        code: JsonRpcErrorCodes.ErrorCodeInvalidParams,
        message: 'Invalid params',
        data: 'Key change request invalid',
      };
      const parsedError = parseJsonRpcError(rpcError);
      expect(parsedError).toBeInstanceOf(TOPRFError);
      expect(parsedError.code).toBe(TOPRFErrorCode.JsonRpcError);
      expect(parsedError.message).toContain('Key change request invalid');
    });

    it('should parse InvalidParams error with JSON data as JsonRpcError', () => {
      const rpcError: JSONRPCError = {
        code: JsonRpcErrorCodes.ErrorCodeInvalidParams,
        message: 'Invalid params',
        data: {
          details: 'Missing required fields',
        },
      };
      const parsedError = parseJsonRpcError(rpcError);
      expect(parsedError).toBeInstanceOf(TOPRFError);
      expect(parsedError.code).toBe(TOPRFErrorCode.JsonRpcError);
      expect(parsedError.message).toContain('Missing required fields');
    });

    it('should parse Internal error with data as JsonRpcError', () => {
      const rpcError: JSONRPCError = {
        code: JsonRpcErrorCodes.ErrorCodeInternal,
        message: 'Internal error',
        data: 'Failed to prepare nodes',
      };
      const parsedError = parseJsonRpcError(rpcError);
      expect(parsedError).toBeInstanceOf(TOPRFError);
      expect(parsedError.code).toBe(TOPRFErrorCode.JsonRpcError);
      expect(parsedError.message).toContain('Failed to prepare nodes');
    });

    it('should parse Internal error without data as JsonRpcError', () => {
      const rpcError: JSONRPCError = {
        code: JsonRpcErrorCodes.ErrorCodeInternal,
        message: 'Internal error',
      };
      const parsedError = parseJsonRpcError(rpcError);
      expect(parsedError).toBeInstanceOf(TOPRFError);
      expect(parsedError.code).toBe(TOPRFErrorCode.JsonRpcError);
      expect(parsedError.message).toContain('Internal error');
    });

    it('should parse unknown error codes as Default error', () => {
      const rpcError: JSONRPCError = {
        code: -404,
        message: 'Unknown error',
      };
      const parsedError = parseJsonRpcError(rpcError);
      expect(parsedError).toBeInstanceOf(TOPRFError);
      expect(parsedError.code).toBe(TOPRFErrorCode.Default);
      expect(parsedError.message).toContain('Unknown error');
    });
  });

  it('should be able to parse TOPRFError from SomeError', () => {
    const someError = TOPRFError.default('Test error');
    const error = getTOPRFError(someError);
    expect(error).toBeInstanceOf(TOPRFError);
    expect((error as TOPRFError).code).toBe(TOPRFErrorCode.Default);

    // Test with a non-TOPRFError
    const nonTOPRFError = new Error('Test error');
    const error2 = getTOPRFError(nonTOPRFError);
    expect(error2).toBe(nonTOPRFError);
  });
});

describe('createKeyChangeProof', () => {
  /**
   * Recovers the uncompressed secp256k1 public key hex from an r+s+v signature.
   *
   * @param signatureHex - Hex-encoded r+s+v signature.
   * @param hash - 32-byte digest that was signed.
   * @returns Uncompressed public key hex string.
   */
  const recoverSignerHex = (signatureHex: string, hash: Uint8Array): string => {
    const compact = signatureHex.slice(0, 128);
    const recovery = parseInt(signatureHex.slice(128, 130), 16) - 27;
    const recoveredSignature =
      secp256k1.Signature.fromCompact(compact).addRecoveryBit(recovery);
    return uint8ArrayToHex(
      recoveredSignature.recoverPublicKey(hash).toRawBytes(false),
    );
  };

  it('binds share data, new pubKey, verifier, and verifierId in boundOldKeySignature', () => {
    const oldPrivBytes = secp256k1.utils.randomPrivateKey();
    const oldPrivKey = BigInt(`0x${uint8ArrayToHex(oldPrivBytes)}`);
    const oldPubHex = uint8ArrayToHex(
      secp256k1.ProjectivePoint.fromPrivateKey(oldPrivBytes).toRawBytes(false),
    );
    const newPubHex = uint8ArrayToHex(
      secp256k1.ProjectivePoint.fromPrivateKey(
        secp256k1.utils.randomPrivateKey(),
      ).toRawBytes(false),
    );
    const shareValue = new BN('01020304', 16);

    const proof = createKeyChangeProof(
      shareValue,
      2,
      1,
      oldPrivKey,
      newPubHex,
      'google',
      'alice@example.com',
    );

    expect(proof.boundOldKeySignature).toMatch(/^[0-9a-f]{130}$/u);
    expect('oldKeySignature' in proof).toBe(false);

    const expectedPayload = JSON.stringify({
      share_data: shareValue.toArrayLike(Buffer, 'be', 32).toString('base64'),
      key_share_index: 2,
      node_index: 1,
      timestamp: proof.signatureTimestamp,
      pub_key: newPubHex,
      verifier: 'google',
      verifier_id: 'alice@example.com',
    });
    expect(
      recoverSignerHex(proof.boundOldKeySignature, keccak256(expectedPayload)),
    ).toBe(oldPubHex);

    for (const tampered of [
      {
        pub_key: oldPubHex,
        verifier: 'google',
        verifier_id: 'alice@example.com',
      },
      {
        pub_key: newPubHex,
        verifier: 'discord',
        verifier_id: 'alice@example.com',
      },
      {
        pub_key: newPubHex,
        verifier: 'google',
        verifier_id: 'bob@example.com',
      },
    ]) {
      const tamperedPayload = JSON.stringify({
        share_data: shareValue.toArrayLike(Buffer, 'be', 32).toString('base64'),
        key_share_index: 2,
        node_index: 1,
        timestamp: proof.signatureTimestamp,
        ...tampered,
      });
      expect(
        recoverSignerHex(
          proof.boundOldKeySignature,
          keccak256(tamperedPayload),
        ),
      ).not.toBe(oldPubHex);
    }
  });

  it('produces the deterministic cross-language vector matching sss-service', () => {
    const nowSpy = jest
      .spyOn(Date, 'now')
      .mockReturnValue(1_700_000_000 * 1000);
    try {
      const oldPrivHex =
        '1111111111111111111111111111111111111111111111111111111111111111';
      const newPrivHex =
        '2222222222222222222222222222222222222222222222222222222222222222';
      const newPubHex = uint8ArrayToHex(
        secp256k1.getPublicKey(newPrivHex, false),
      );
      const proof = createKeyChangeProof(
        new BN('01020304', 16),
        2,
        1,
        BigInt(`0x${oldPrivHex}`),
        newPubHex,
        'google',
        'r&d+alice<1>@example.com',
      );
      expect(proof).toStrictEqual({
        boundOldKeySignature:
          '2fcd85ee731afd9c98339055f0dfb8270978ae619289b4c2ec48dbb0029cd0b540565d24d3d5ccf38871654601f466f2d372d01b9455fee57974818e6cf8787c1c',
        signatureTimestamp: 1_700_000_000,
      });
    } finally {
      nowSpy.mockRestore();
    }
  });

  it('rejects empty pubKey, verifier, or verifierId', () => {
    const oldPrivKey = BigInt(
      `0x${uint8ArrayToHex(secp256k1.utils.randomPrivateKey())}`,
    );
    const newPubHex = uint8ArrayToHex(
      secp256k1.getPublicKey(secp256k1.utils.randomPrivateKey(), false),
    );
    const shareValue = new BN('01020304', 16);

    expect(() =>
      createKeyChangeProof(
        shareValue,
        2,
        1,
        oldPrivKey,
        '',
        'google',
        'alice@example.com',
      ),
    ).toThrow(
      'Bound key change proof requires non-empty pubKey, verifier, and verifierId',
    );
    expect(() =>
      createKeyChangeProof(
        shareValue,
        2,
        1,
        oldPrivKey,
        newPubHex,
        '',
        'alice@example.com',
      ),
    ).toThrow(
      'Bound key change proof requires non-empty pubKey, verifier, and verifierId',
    );
    expect(() =>
      createKeyChangeProof(
        shareValue,
        2,
        1,
        oldPrivKey,
        newPubHex,
        'google',
        '',
      ),
    ).toThrow(
      'Bound key change proof requires non-empty pubKey, verifier, and verifierId',
    );
  });

  it('throws instead of dropping proof when generateShareImportItems receives partial keyChange args', async () => {
    const oldPrivKey = BigInt(
      `0x${uint8ArrayToHex(secp256k1.utils.randomPrivateKey())}`,
    );
    const nodePubHex = uint8ArrayToHex(
      secp256k1.getPublicKey(secp256k1.utils.randomPrivateKey(), false),
    );

    const untypedGenerate = generateShareImportItems as unknown as (
      ...callArgs: unknown[]
    ) => Promise<unknown>;

    await expect(
      untypedGenerate(
        {
          1: 'https://node1.example/jrpc',
          2: 'https://node2.example/jrpc',
          3: 'https://node3.example/jrpc',
          4: 'https://node4.example/jrpc',
        },
        [
          {
            authToken: Buffer.from('token-1').toString('base64'),
            nodeIndex: 1,
            nodePubKey: nodePubHex,
          },
        ],
        123456n,
        2,
        oldPrivKey,
      ),
    ).rejects.toThrow(
      'Key change share import items require oldAuthPrivKey, pubKey, verifier, and verifierId',
    );
  });

  it('wires pubKey, grouped/default verifier, and userId into createKeyChangeRequestParams', async () => {
    const oldPrivBytes = secp256k1.utils.randomPrivateKey();
    const oldPrivKey = BigInt(`0x${uint8ArrayToHex(oldPrivBytes)}`);
    const newAuthPubKey = secp256k1.ProjectivePoint.fromPrivateKey(
      secp256k1.utils.randomPrivateKey(),
    ).toRawBytes(false);
    const nodeKeyBytes = secp256k1.utils.randomPrivateKey();
    const nodePubHex = uint8ArrayToHex(
      secp256k1.ProjectivePoint.fromPrivateKey(nodeKeyBytes).toRawBytes(false),
    );

    const baseInput = {
      nodeEndpointsMap: {
        1: 'https://node1.example/jrpc',
        2: 'https://node2.example/jrpc',
        3: 'https://node3.example/jrpc',
        4: 'https://node4.example/jrpc',
      },
      authTokens: [
        {
          authToken: Buffer.from('token-1').toString('base64'),
          nodeIndex: 1,
          nodePubKey: nodePubHex,
        },
      ],
      keyShareIndex: 3,
      authConnectionId: 'google',
      userId: 'alice@example.com',
      newOprfKey: 123456n,
      newAuthPubKey,
      oldAuthPrivKey: oldPrivKey,
    };

    const groupedParams = await createKeyChangeRequestParams({
      ...baseInput,
      groupedAuthConnectionId: 'aggregate-google',
    });

    expect(groupedParams.verifier).toBe('aggregate-google');
    expect(groupedParams.verifierId).toBe('alice@example.com');
    expect(groupedParams.pubKey).toBe(uint8ArrayToHex(newAuthPubKey));

    const wire = toSnakeCaseKeys(groupedParams) as {
      share_import_items: {
        bound_old_key_signature?: string;
        old_key_signature?: string;
        signature_timestamp?: number;
      }[];
    };
    expect(wire.share_import_items[0].bound_old_key_signature).toMatch(
      /^[0-9a-f]{130}$/u,
    );
    expect(wire.share_import_items[0].old_key_signature).toBeUndefined();
    expect(wire.share_import_items[0].signature_timestamp).toBeGreaterThan(0);

    const defaultParams = await createKeyChangeRequestParams(baseInput);
    expect(defaultParams.verifier).toBe('google');
    expect(defaultParams.verifierId).toBe('alice@example.com');
    expect(defaultParams.pubKey).toBe(uint8ArrayToHex(newAuthPubKey));
  });
});
