import { useState } from "react";

function detectIsMac() {
  if (typeof navigator === "undefined") return false;
  const platform =
    navigator.userAgentData?.platform ||
    navigator.platform ||
    navigator.userAgent ||
    "";
  return /mac|iphone|ipad|ipod/i.test(platform);
}

export function useIsMac() {
  const [isMac] = useState(detectIsMac);
  return isMac;
}
