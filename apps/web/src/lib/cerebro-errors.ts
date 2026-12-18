export const isApiUnavailableError = (error: string | null | undefined) =>
  Boolean(error && /(?:\b50[234]\b|unable to reach|timed out|failed to fetch|fetch failed|networkerror|econnrefused)/i.test(error));

export const productErrorCopy = (
  error: string | null | undefined,
  fallback = "This view could not load.",
) => {
  const message = error?.trim();
  if (!message) return fallback;
  if (/no fixture is registered/i.test(message)) {
    return "The local fixture dataset does not include records for this view.";
  }
  if (/no fixture .* found/i.test(message)) {
    return "No matching fixture record was found for this view.";
  }
  const failed = /^Cerebro request failed \((\d{3})\)(?: for (\S+))?(?: after \S+)?(?::\s*([\s\S]*))?$/i.exec(message);
  if (failed) {
    const [, status, path, detail] = failed;
    const request = path ? path.split("?")[0] : "The request";
    const reason = detail?.trim() ? `: ${detail.trim().slice(0, 200)}` : "";
    return `${fallback} ${request} returned ${status}${reason}.`;
  }
  if (/cerebro request failed/i.test(message)) {
    return fallback;
  }
  if (/openapi|resource metadata/i.test(message)) {
    return "API resource metadata could not load.";
  }
  return message;
};
