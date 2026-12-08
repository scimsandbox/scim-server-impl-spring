package de.palsoftware.scim.server.impl.scim.patch;

import de.palsoftware.scim.server.impl.scim.error.ScimException;

import java.util.regex.Pattern;

import static de.palsoftware.scim.server.impl.scim.error.ScimException.SCIM_TYPE_INVALID_FILTER;
import static de.palsoftware.scim.server.impl.scim.error.ScimException.SCIM_TYPE_INVALID_PATH;

/**
 * Shared RFC 7644 §3.4.2.2 / §3.5.2 Figure 7 SCIM PATCH path syntax validation
 * and quote-aware valuePath parsing.
 */
public final class ScimPathSyntax {

    private static final String INVALID_PATH_MSG_PREFIX = "Invalid SCIM PATCH path syntax: ";

    // RFC 7644 §3.4.2.2 / Figure 7:
    // ATTRNAME = ALPHA *(nameChar) where nameChar = "-" / "_" / DIGIT / ALPHA
    // subAttr allows standard ATTRNAME or the RFC 7643 §2.4 '$ref' sub-attribute (case-insensitive)
    private static final String ATTR_NAME_REGEX = "[A-Za-z][A-Za-z0-9_-]*";
    private static final String SUB_ATTR_REGEX = "(?:[A-Za-z][A-Za-z0-9_-]*|\\$[Rr][Ee][Ff])";

    public static final Pattern ATTR_NAME_PATTERN = Pattern.compile("^" + ATTR_NAME_REGEX + "$");
    public static final Pattern SUB_ATTR_PATTERN = Pattern.compile("^" + SUB_ATTR_REGEX + "$");
    public static final Pattern SIMPLE_ATTR_PATH_PATTERN = Pattern.compile(
            "^" + ATTR_NAME_REGEX + "(?:\\." + SUB_ATTR_REGEX + ")?$");

    private ScimPathSyntax() {
        /* Utility class */
    }

    public record ParsedValuePath(String attr, String filter, String subAttr) {
    }

    /**
     * Finds the first closing {@code ]} after {@code openBracketIndex} that is not inside
     * a double-quoted string literal (respecting {@code \"} / {@code \\} escapes).
     *
     * @return index of the matching {@code ]}, or {@code -1} if unclosed
     */
    public static int findClosingBracketOutsideQuotes(String path, int openBracketIndex) {
        boolean inQuotes = false;
        for (int i = openBracketIndex + 1; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c == '\\' && inQuotes && i + 1 < path.length()) {
                i++;
                continue;
            }
            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == ']' && !inQuotes) {
                return i;
            }
        }
        return -1;
    }

    /**
     * Parses a SCIM valuePath ({@code attrName[valFilter]} or {@code attrName[valFilter].subAttr})
     * using quote-aware bracket scanning.
     *
     * @return {@link ParsedValuePath} when {@code path} is a valid valuePath, or {@code null} when
     *         {@code path} is {@code null} or contains neither {@code [} nor {@code ]}
     * @throws ScimException {@code 400 invalidPath} for malformed bracket/attribute/sub-attribute syntax,
     *                       or {@code 400 invalidFilter} when the bracketed filter expression is blank
     */
    public static ParsedValuePath parseValuePath(String path) {
        if (path == null) {
            return null;
        }
        int openIdx = path.indexOf('[');
        int anyCloseIdx = path.indexOf(']');
        if (openIdx < 0 && anyCloseIdx < 0) {
            return null;
        }
        if (openIdx < 0) {
            throw new ScimException(400, SCIM_TYPE_INVALID_PATH, INVALID_PATH_MSG_PREFIX + path);
        }
        String attr = path.substring(0, openIdx);
        if (!ATTR_NAME_PATTERN.matcher(attr).matches()) {
            throw new ScimException(400, SCIM_TYPE_INVALID_PATH, INVALID_PATH_MSG_PREFIX + path);
        }
        int closeIdx = findClosingBracketOutsideQuotes(path, openIdx);
        if (closeIdx < 0) {
            throw new ScimException(400, SCIM_TYPE_INVALID_PATH, "Unclosed bracket in PATCH path: " + path);
        }
        String subAttr = parseValuePathRemainder(path.substring(closeIdx + 1), path);
        String filter = path.substring(openIdx + 1, closeIdx);
        if (filter.isBlank()) {
            throw new ScimException(400, SCIM_TYPE_INVALID_FILTER, "Empty filter expression in PATCH path: " + path);
        }
        return new ParsedValuePath(attr, filter, subAttr);
    }

    private static String parseValuePathRemainder(String remainder, String fullPath) {
        if (remainder.isEmpty()) {
            return null;
        }
        if (!remainder.startsWith(".")) {
            throw new ScimException(400, SCIM_TYPE_INVALID_PATH, INVALID_PATH_MSG_PREFIX + fullPath);
        }
        String subAttr = remainder.substring(1);
        if (!SUB_ATTR_PATTERN.matcher(subAttr).matches()) {
            throw new ScimException(400, SCIM_TYPE_INVALID_PATH, INVALID_PATH_MSG_PREFIX + fullPath);
        }
        return subAttr;
    }
}
