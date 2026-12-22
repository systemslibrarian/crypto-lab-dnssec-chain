/**
 * The shared Challenge component is TypeScript source, so this lab's strict settings check it too.
 * It passes `signal: undefined` to `fetch`, which browsers treat as "no signal", but the option
 * `exactOptionalPropertyTypes` refuses it. This declaration allows that one call and nothing else.
 */
declare function fetch(input: string, init: { readonly signal: AbortSignal | undefined }): Promise<Response>;
