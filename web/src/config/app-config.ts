import { t } from "@/i18n";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Fixpoint",
  version: packageJson.version,
  copyright: `© ${currentYear}, Fixpoint.`,
  meta: {
    title: t("Fixpoint — Vulnerability Remediation Console"),
    description: t("Find, ticket, fix and verify vulnerabilities end to end"),
  },
};
