package org.cryptomator.cli;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class LineByLineInputStreamTest {

    @ParameterizedTest(name = "line separator {0}")
    @ValueSource(strings = {"\n", "\r\n"})
    @DisplayName("each new BufferedReader only consumes its own line")
    void eachReaderOnlyConsumesItsOwnLine(String separator) throws IOException {
        var input = "first-äöü" + separator + "second" + separator + "third";
        var in = new LineByLineInputStream(new ByteArrayInputStream(input.getBytes(StandardCharsets.UTF_8)));

        // this mimics picocli, which creates a fresh reader for every interactive option
        assertEquals("first-äöü", new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)).readLine());
        assertEquals("second", new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)).readLine());
        assertEquals("third", new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)).readLine());
        assertNull(new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)).readLine());
    }
}
