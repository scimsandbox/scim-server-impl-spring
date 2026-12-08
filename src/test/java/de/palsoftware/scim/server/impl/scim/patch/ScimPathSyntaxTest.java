package de.palsoftware.scim.server.impl.scim.patch;

import de.palsoftware.scim.server.impl.scim.error.ScimException;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ScimPathSyntaxTest {

    @Test
    void simpleAttrPath_validAndInvalidNames() {
        for (String valid : List.of(
                "title",
                "userName",
                "x509Certificates",
                "attr_1-2",
                "name.givenName",
                "manager.$ref",
                "manager.$REF",
                "members.$Ref")) {
            assertTrue(ScimPathSyntax.SIMPLE_ATTR_PATH_PATTERN.matcher(valid).matches(),
                    "Expected valid simple path: " + valid);
        }

        for (String invalid : List.of(
                "",
                "$ref",
                "$bad",
                "ti$tle",
                "em$ails",
                "name.gi$venName",
                "name.$bad",
                ".title",
                "title.",
                "name..givenName",
                "name.givenName.extra",
                "123bad",
                "title with space")) {
            assertFalse(ScimPathSyntax.SIMPLE_ATTR_PATH_PATTERN.matcher(invalid).matches(),
                    "Expected invalid simple path: " + invalid);
        }
    }

    @Test
    void findClosingBracketOutsideQuotes_handlesQuotesAndEscapes() {
        for (String valid : List.of(
                "emails[type eq \"work\"]",
                "emails[value eq \"a]b\"]",
                "emails[value eq \"a\\\"b]\"]",
                "emails[value eq \"a\\\\\"]")) {
            assertEquals(valid.length() - 1, ScimPathSyntax.findClosingBracketOutsideQuotes(valid, 6), valid);
        }
        assertEquals(-1, ScimPathSyntax.findClosingBracketOutsideQuotes("emails[value eq \"unclosed]", 6));
        assertEquals(-1, ScimPathSyntax.findClosingBracketOutsideQuotes("emails[value eq \"trailing\\", 6));
        // Backslash outside quotes does not suppress closing bracket
        String backslashOutsideQuotes = "emails[a \\ b]c]";
        assertEquals(backslashOutsideQuotes.indexOf(']'),
                ScimPathSyntax.findClosingBracketOutsideQuotes(backslashOutsideQuotes, 6));
    }

    @Test
    void parseValuePath_returnsNullWhenNoBracketsOrNull() {
        assertNull(ScimPathSyntax.parseValuePath(null));
        assertNull(ScimPathSyntax.parseValuePath("title"));
        assertNull(ScimPathSyntax.parseValuePath("name.givenName"));
        assertNull(ScimPathSyntax.parseValuePath("..invalid..path"));
    }

    @Test
    void parseValuePath_parsesValidFilteredPaths() {
        ScimPathSyntax.ParsedValuePath noSub = ScimPathSyntax.parseValuePath("emails[type eq \"work\"]");
        assertNotNull(noSub);
        assertEquals("emails", noSub.attr());
        assertEquals("type eq \"work\"", noSub.filter());
        assertNull(noSub.subAttr());

        ScimPathSyntax.ParsedValuePath withSub = ScimPathSyntax.parseValuePath("emails[value eq \"a\\\"b]c\"].display");
        assertNotNull(withSub);
        assertEquals("emails", withSub.attr());
        assertEquals("value eq \"a\\\"b]c\"", withSub.filter());
        assertEquals("display", withSub.subAttr());

        ScimPathSyntax.ParsedValuePath withRef = ScimPathSyntax.parseValuePath("members[value eq \"1\"].$REF");
        assertNotNull(withRef);
        assertEquals("members", withRef.attr());
        assertEquals("value eq \"1\"", withRef.filter());
        assertEquals("$REF", withRef.subAttr());
    }

    @Test
    void parseValuePath_rejectsMalformedSyntaxWith400InvalidPath() {
        for (String badPath : List.of(
                "emails]",
                "[type eq \"work\"]",
                "123[type eq \"work\"]",
                "em$ails[type eq \"work\"]",
                "emails[type eq \"work\"",
                "emails[type eq \"unclosed]",
                "emails[type eq \"work\"]].value",
                "emails[type eq \"work\"][1]",
                "groups[value eq \"1\"]].display",
                "emails[type eq \"work\"]extra",
                "emails[type eq \"work\"].",
                "emails[type eq \"work\"]..value",
                "emails[type eq \"work\"].value.extra",
                "emails[type eq \"work\"].$bad",
                "emails[type eq \"work\"].va$lue")) {
            ScimException ex = assertThrows(ScimException.class,
                    () -> ScimPathSyntax.parseValuePath(badPath),
                    "Expected 400 invalidPath for: " + badPath);
            assertEquals(400, ex.getHttpStatus(), badPath);
            assertEquals(ScimException.SCIM_TYPE_INVALID_PATH, ex.getScimType(), badPath);
        }
    }

    @Test
    void parseValuePath_rejectsEmptyFilterWith400InvalidFilter() {
        for (String emptyFilterPath : List.of("emails[]", "emails[].value", "emails[   ].$ref", "groups[]")) {
            ScimException ex = assertThrows(ScimException.class,
                    () -> ScimPathSyntax.parseValuePath(emptyFilterPath),
                    "Expected 400 invalidFilter for: " + emptyFilterPath);
            assertEquals(400, ex.getHttpStatus(), emptyFilterPath);
            assertEquals(ScimException.SCIM_TYPE_INVALID_FILTER, ex.getScimType(), emptyFilterPath);
        }
    }
}
