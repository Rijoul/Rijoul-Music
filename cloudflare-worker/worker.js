// Test ML-KEM-768 et export des clés - RIJOUL MUSIC
export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method !== "GET") {
      return Response.json(
        { service: "RIJOUL MUSIC CRYPTO", error: "Method not allowed" },
        { status: 405 }
      );
    }

    if (url.pathname === "/") {
      return Response.json({
        service: "RIJOUL MUSIC CRYPTO",
        status: "online",
        version: "1.0.2",
        postQuantum: "ML-KEM-768-export-test"
      });
    }

    if (url.pathname === "/pqc-test") {
      try {
        const keyPair = await crypto.subtle.generateKey(
          "ML-KEM-768",
          true,
          ["encapsulateBits", "decapsulateBits"]
        );

        if (!("publicKey" in keyPair) || !("privateKey" in keyPair)) {
          throw new Error("ML-KEM key pair was not created");
        }

        const { sharedKey, ciphertext } =
          await crypto.subtle.encapsulateBits(
            "ML-KEM-768",
            keyPair.publicKey
          );

        const recoveredKey = await crypto.subtle.decapsulateBits(
          "ML-KEM-768",
          keyPair.privateKey,
          ciphertext
        );

        const sharedA = new Uint8Array(sharedKey);
        const sharedB = new Uint8Array(recoveredKey);
        const matches =
          sharedA.length === sharedB.length &&
          sharedA.every((byte, index) => byte === sharedB[index]);

        const publicKeyBytes = await crypto.subtle.exportKey(
          "spki",
          keyPair.publicKey
        );
        const privateKeyBytes = await crypto.subtle.exportKey(
          "pkcs8",
          keyPair.privateKey
        );

        return Response.json({
          service: "RIJOUL MUSIC CRYPTO",
          status: matches ? "success" : "failed",
          algorithm: "ML-KEM-768",
          supported: true,
          sharedSecretsMatch: matches,
          publicKeyExport: "success",
          privateKeyExport: "success",
          publicKeyLength: publicKeyBytes.byteLength,
          privateKeyLength: privateKeyBytes.byteLength,
          ciphertextLength: new Uint8Array(ciphertext).length
        });
      } catch (error) {
        return Response.json(
          {
            service: "RIJOUL MUSIC CRYPTO",
            status: "error",
            algorithm: "ML-KEM-768",
            supported: false,
            message: error instanceof Error ? error.message : String(error)
          },
          { status: 500 }
        );
      }
    }

    return Response.json(
      { service: "RIJOUL MUSIC CRYPTO", error: "Not found" },
      { status: 404 }
    );
  }
};
