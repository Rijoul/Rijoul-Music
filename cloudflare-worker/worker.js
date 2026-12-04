// Test ML-KEM-768 : export et reimport des clés - RIJOUL MUSIC
export default {
  async fetch(request, env) {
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
        version: "1.0.4",
        postQuantum: "ML-KEM-768-secret-test"
      });
    }

    if (url.pathname === "/pqc-secret-test") {
      try {
        if (!env.MLKEM_PRIVATE_KEY) {
          throw new Error("MLKEM_PRIVATE_KEY secret is missing");
        }

        const binary = atob(env.MLKEM_PRIVATE_KEY.trim());
        const privateBytes = Uint8Array.from(
          binary,
          character => character.charCodeAt(0)
        );

        const privateKey = await crypto.subtle.importKey(
          "pkcs8",
          privateBytes,
          "ML-KEM-768",
          false,
          ["decapsulateBits"]
        );

        return Response.json({
          service: "RIJOUL MUSIC CRYPTO",
          status: "success",
          algorithm: "ML-KEM-768",
          privateKeySecret: "available",
          privateKeyImport: "success"
        });
      } catch (error) {
        return Response.json(
          {
            service: "RIJOUL MUSIC CRYPTO",
            status: "error",
            algorithm: "ML-KEM-768",
            privateKeySecret: env.MLKEM_PRIVATE_KEY ? "present" : "missing",
            message: error instanceof Error ? error.message : String(error)
          },
          { status: 500 }
        );
      }
    }

    if (url.pathname === "/pqc-test") {
      try {
        const originalPair = await crypto.subtle.generateKey(
          "ML-KEM-768",
          true,
          ["encapsulateBits", "decapsulateBits"]
        );

        const publicBytes = await crypto.subtle.exportKey(
          "spki",
          originalPair.publicKey
        );
        const privateBytes = await crypto.subtle.exportKey(
          "pkcs8",
          originalPair.privateKey
        );

        const importedPublic = await crypto.subtle.importKey(
          "spki",
          publicBytes,
          "ML-KEM-768",
          true,
          ["encapsulateBits"]
        );
        const importedPrivate = await crypto.subtle.importKey(
          "pkcs8",
          privateBytes,
          "ML-KEM-768",
          true,
          ["decapsulateBits"]
        );

        const { sharedKey, ciphertext } =
          await crypto.subtle.encapsulateBits(
            "ML-KEM-768",
            importedPublic
          );

        const recoveredKey = await crypto.subtle.decapsulateBits(
          "ML-KEM-768",
          importedPrivate,
          ciphertext
        );

        const sharedA = new Uint8Array(sharedKey);
        const sharedB = new Uint8Array(recoveredKey);
        const matches =
          sharedA.length === sharedB.length &&
          sharedA.every((byte, index) => byte === sharedB[index]);

        return Response.json({
          service: "RIJOUL MUSIC CRYPTO",
          status: matches ? "success" : "failed",
          algorithm: "ML-KEM-768",
          supported: true,
          publicKeyExport: "success",
          privateKeyExport: "success",
          publicKeyImport: "success",
          privateKeyImport: "success",
          sharedSecretsMatchAfterImport: matches,
          publicKeyLength: publicBytes.byteLength,
          privateKeyLength: privateBytes.byteLength,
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
