"""Dependency-upgrade exclusion rules for production-safe updates.

Security notes:
- This module contains only static allow/deny metadata and no credentials.
- Exclusions prevent automated changes to non-production/test-only dependencies,
  internal Honeywell artifacts, and private/static JAR coordinates.
"""

import re

NON_PRODUCTION_SCOPES = {"test", "provided"}

# Matches a pre-release / milestone qualifier anywhere in a version string.
_PRERELEASE_VERSION_PATTERN = re.compile(
    r"(?i)(?:^|[.\-_])(?:m\d+|alpha|beta|rc\d*|cr\d*|snapshot|preview|pre|dev|ea|milestone)\d*(?:[.\-_]|$)"
)

# Passed to `mvn versions:display-dependency-updates` as -Dmaven.version.ignore
# so unstable candidates are filtered out by Maven itself, before they ever
# reach the agent. This is the first of two independent guards; the second is
# is_safe_upgrade_target() below.
UNSTABLE_VERSION_IGNORE_REGEXES = (
    r".*[-.\_][Mm]\d+",
    r"(?i).*[-.\_]alpha.*",
    r"(?i).*[-.\_]beta.*",
    r"(?i).*[-.\_]rc\d*",
    r"(?i).*[-.\_]cr\d*",
    r"(?i).*[-.\_]snapshot",
    r"(?i).*[-.\_]preview.*",
    r"(?i).*[-.\_]milestone.*",
    r"(?i).*[-.\_]ea\d*",
    r"(?i).*[-.\_]dev\d*",
    r"(?i).*[-.\_]jdk\d+",
    r"(?i).*[-.\_]android",
)

_VERSION_QUALIFIER_PATTERN = re.compile(r"^\d+(?:\.\d+)*[.\-_]?")


def is_prerelease_version(version: str) -> bool:
    """Return True if *version* is a pre-release / milestone version.

    Examples considered pre-release (return True):
      2.1.0-M1, 2.2.0-M2, 4.1.0-M1, 5.0.0-alpha1, 6.0.0.Beta3, 1.2-RC1,
      3.0.0-SNAPSHOT, 2.0.0-preview, 1.0.0.CR2
    Examples considered stable (return False):
      33.6.0-jre, 2.14.0, 1.9.25.1, 4.5.0, 0.14.1, 2.2.9, 5.19.1
    """
    if not version:
        return False
    return bool(_PRERELEASE_VERSION_PATTERN.search(version))


def version_qualifier(version: str) -> str:
    """Return the non-numeric suffix of a version, lower-cased.

    "2.14.0" -> "", "33.6.0-jre" -> "jre", "7.4.5.Final" -> "final",
    "1.18.11-jdk5" -> "jdk5", "1.3.75-Copy" -> "copy".
    """
    if not version:
        return ""
    return _VERSION_QUALIFIER_PATTERN.sub("", version.strip()).lower()


def is_safe_upgrade_target(old_version: str, new_version: str) -> tuple[bool, str]:
    """Decide whether bumping old_version -> new_version is production-safe.

    Rejects pre-release/milestone targets, and any target whose qualifier
    differs from the current one. The latter blocks flavour switches and
    look-alike artefacts that are not real upgrades, such as
    1.18.11 -> 1.18.11-jdk5, 1.3.75 -> 1.3.75-Copy or 33.6.0-jre -> 33.6.0-android.
    """
    if is_prerelease_version(new_version):
        return False, f"{new_version} is a pre-release/unstable version"
    old_qualifier = version_qualifier(old_version)
    new_qualifier = version_qualifier(new_version)
    if old_qualifier != new_qualifier:
        return False, (
            f"{new_version} changes the release qualifier ('"
            f"{old_qualifier or 'none'}' -> '{new_qualifier or 'none'}'), which is a variant rather than an upgrade"
        )
    return True, ""


NON_PRODUCTION_PROPERTIES = {"mockito.version", "powermock.version", "cucumber.version"}

# Test-only / tooling artifacts that must never be bumped by this agent.
# NOTE: `byte-buddy` itself is a PRODUCTION dependency here and is deliberately
# absent; only `byte-buddy-agent` (the test-time attach helper) is excluded.
NON_PRODUCTION_ARTIFACT_IDS = {
    "junit",
    "junit-jupiter",
    "junit-jupiter-api",
    "junit-jupiter-engine",
    "junit-vintage-engine",
    "mockito-core",
    "mockito-inline",
    "mockito-junit-jupiter",
    "powermock-core",
    "powermock-api-mockito2",
    "powermock-api-support",
    "powermock-api-mockito-common",
    "powermock-reflect",
    "powermock-module-junit4",
    "powermock-module-junit4-common",
    "cucumber-core",
    "cucumber-java",
    "cucumber-junit",
    "cucumber-picocontainer",
    "cucumber-spring",
    "easymock",
    "hamcrest-core",
    "hamcrest-junit",
    "hamcrest-all",
    "cglib",
    "byte-buddy-agent",
    "objenesis",
    "aspectjtools",
    "aspectjmatcher",
    "FastInfoset",
    "stax-ex",
}

# Internal Honeywell / private coordinates that are not published to a public
# repository, so an "update" can never be resolved for them.
SKIP_GROUP_IDS = {
    "com.honeywell.icss",
    "com.honeywell.icss.am",
    "com.honeywell.icss.common",
    "com.honeywell.icss.java-common",
    "com.honeywell.icss.vse",
    "common.internal.com.honeywell.icss",
    "com.honeywell.hfcs",
    "com.honeywell.hfcs.common",
    "com.honeywell.hfcs.vse",
    "com.honeywell.hfcsenterprise",
    "com.honeywell.hfcsenterprise.hfcscryptomanager",
    "com.hynnet",
    "com.oracle.ojdbc",
    "com.prosysopc.ua",
    "org.jtelnet",
}

# Build-time plugins: not production dependencies.
NON_PRODUCTION_PLUGIN_IDS = {
    "maven-compiler-plugin",
    "maven-surefire-plugin",
    "maven-jar-plugin",
    "maven-war-plugin",
    "maven-assembly-plugin",
    "maven-dependency-plugin",
    "maven-javadoc-plugin",
    "maven-release-plugin",
    "maven-jarsigner-plugin",
    "build-helper-maven-plugin",
    "jacoco-maven-plugin",
    "sonar-maven-plugin",
    "artifactory-maven-plugin",
}
