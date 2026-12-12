/** Both runners migrate or clear tables. Reject overrides before pg sees the URL. */
export function isolatedDatabaseUrl(raw: string | undefined): string {
  const url = raw && URL.canParse(raw) ? new URL(raw) : null;
  if (!raw || !url ||
      !['postgres:', 'postgresql:'].includes(url.protocol) ||
      !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) ||
      url.search || url.hash || !/^\/[^/]*_test$/.test(url.pathname)) {
    throw new Error(
      'Refusing to run the test suite: expected a local PostgreSQL *_test database without query parameters or fragments.',
    );
  }
  return raw;
}
