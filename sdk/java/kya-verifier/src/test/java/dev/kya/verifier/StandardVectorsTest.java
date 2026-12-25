package dev.kya.verifier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.kya.verifier.StructuredFields.Item;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Published examples, so that we do not only agree with our own signer. */
class StandardVectorsTest {

    private static Crypto.TaskKey key(String x) {
        return Crypto.ed25519Key(Jws.JSON.valueToTree(Map.of("kty", "OKP", "crv", "Ed25519", "x", x)));
    }

    @Test
    void rfc8037ThumbprintExample() {
        assertThat(key("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo").thumbprint())
                .isEqualTo("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
    }

    @Test
    void rfc9421Ed25519Example() {
        SignedRequest request = new SignedRequest("POST", "example.com", "/foo", "param=Value&Pet=dog", Map.of(
                "date", "Tue, 20 Apr 2021 02:07:55 GMT", "content-type", "application/json", "content-length", "18"), new byte[0]);
        HttpSignature signature = HttpSignature.parse(
                "sig-b26=(\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\")"
                        + ";created=1618884473;keyid=\"test-key-ed25519\"",
                "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:",
                params -> true);
        var publicKey = key("JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs").key();

        assertThat(Crypto.verify(publicKey, signature.base(request), signature.value())).isTrue();
        assertThat(Crypto.verify(publicKey, signature.base(request).replace("/foo", "/bar"), signature.value())).isFalse();
    }

    @Test
    void serializesCanonically() {
        Item item = StructuredFields.parseDictionary("a=1, sig1=(  \"@method\"   \"x\" ); created=5;keyid=\"k\\\"1\";flag").get("sig1");
        assertThat(StructuredFields.serialize(item)).isEqualTo("(\"@method\" \"x\");created=5;keyid=\"k\\\"1\";flag");
        assertThat((List<?>) item.value()).hasSize(2);
    }

    @ParameterizedTest
    @ValueSource(strings = {"a=1,", "a=1, a=2", "A=1", "a=(\"x\"", "a=(\"x\"\"y\")", "a=\"x", "a=:!!:", "a=1.5", "a=", "a=1 b=2", "a=1;p=1;p=2"})
    void rejectsMalformedFields(String text) {
        assertThatThrownBy(() -> StructuredFields.parseDictionary(text)).isInstanceOf(IllegalArgumentException.class);
    }
}
