import { useEffect, useState } from "react";
import { useApp } from "../../stores/app";

const query = "(max-width: 1000px)";

/** True below 1000px window width. */
export function useNarrow() {
  const [narrow, setNarrow] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const media = window.matchMedia(query);
    const on = () => setNarrow(media.matches);
    media.addEventListener("change", on);
    return () => media.removeEventListener("change", on);
  }, []);
  return narrow;
}

/** Narrow windows turn the sidebar into an icon rail so the work area keeps its width; the user can also collapse it. */
export function useRail() {
  const narrow = useNarrow();
  const collapsed = useApp((s) => s.sidebarCollapsed);
  return narrow || collapsed;
}
