// Nouveau déploiement Cloudflare - 04/12/2026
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
        version: "1.0.1",
        postQuantum: "test-ready"
      });
    }

    if (url.pathname === "/pqc-test") {
      try {
        const keyPair = await crypto.subtle.generateKey(
          "ML-KEM-768",
          false,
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

        const matches =
          new Uint8Array(sharedKey).length === new Uint8Array(recoveredKey).length &&
          new Uint8Array(sharedKey).every(
            (byte, index) => byte === new Uint8Array(recoveredKey)[index]
          );

        return Response.json({
          service: "RIJOUL MUSIC CRYPTO",
          status: matches ? "success" : "failed",
          algorithm: "ML-KEM-768",
          supported: true,
          sharedSecretsMatch: matches,
          publicKeyGenerated: true,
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
