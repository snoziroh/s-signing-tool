import { BadgeCheck, House, History, PenLine, Plug, Settings, ShieldCheck, type LucideIcon } from "lucide-react";
import type { Route } from "../../stores/app";

export interface NavItem {
  route: Route;
  label: string;
  icon: LucideIcon;
  /** Shown under the label in the command palette. */
  hint?: string;
  /** Only listed while developer mode is on (Settings → Nhà phát triển). */
  devOnly?: boolean;
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

export const navGroups: NavGroup[] = [
  {
    label: "Ký số",
    items: [
      { route: "home", label: "Trợ lý ký số", icon: House },
      { route: "sign", label: "Ký tài liệu", icon: PenLine },
      { route: "certificates", label: "Chứng thư số", icon: BadgeCheck },
      { route: "verify", label: "Kiểm tra chữ ký", icon: ShieldCheck },
      { route: "history", label: "Lịch sử", icon: History },
    ],
  },
  {
    label: "Kết nối & ứng dụng",
    items: [
      { route: "services", label: "Dịch vụ kết nối", icon: Plug, devOnly: true },
      { route: "settings", label: "Cài đặt", icon: Settings },
    ],
  },
];

export const allNav = navGroups.flatMap((g) => g.items);
