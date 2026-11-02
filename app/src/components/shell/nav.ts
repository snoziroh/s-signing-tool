import { BadgeCheck, History, PenLine, Plug, Settings, ShieldCheck, type LucideIcon } from "lucide-react";
import type { Route } from "../../stores/app";

export interface NavItem {
  route: Route;
  label: string;
  icon: LucideIcon;
  /** Shown under the label in the command palette. */
  hint?: string;
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

export const navGroups: NavGroup[] = [
  {
    label: "Ký số",
    items: [
      { route: "sign", label: "Ký tài liệu", icon: PenLine },
      { route: "certificates", label: "Chứng thư số", icon: BadgeCheck },
      { route: "verify", label: "Kiểm tra chữ ký", icon: ShieldCheck },
      { route: "history", label: "Lịch sử", icon: History },
    ],
  },
  {
    label: "Kết nối & ứng dụng",
    items: [
      { route: "services", label: "Dịch vụ kết nối", icon: Plug },
      { route: "settings", label: "Cài đặt", icon: Settings },
    ],
  },
];

export const allNav = navGroups.flatMap((g) => g.items);
