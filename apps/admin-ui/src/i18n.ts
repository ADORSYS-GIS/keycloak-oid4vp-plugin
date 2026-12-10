import { createInstance } from "i18next";
import FetchBackend from "i18next-fetch-backend";
import { initReactI18next } from "react-i18next";
import type { i18n as i18nType } from "i18next";
import { environment } from "./environment";
import { joinPath } from "./copy/joinPath";

type KeyValue = { key: string; value: string };

// Plugin messages live in the admin theme of the realm the administrator signed
// in to, which can differ from the realm currently being managed.
const ns = environment.realm;

export const i18n: i18nType = createInstance({
  fallbackLng: "en",
  keySeparator: ".",
  nsSeparator: false,
  interpolation: {
    escapeValue: false,
  },
  defaultNS: [ns],
  ns: [ns],
  fallbackNS: [ns],
  backend: {
    // Load the bundle from the admin login realm regardless of which realm the
    // console currently manages.
    loadPath: joinPath(environment.adminBaseUrl, `resources/${ns}/admin/{{lng}}`),
    parse: (data: string) => {
      const messages = JSON.parse(data) as KeyValue[];
      return Object.fromEntries(messages.map(({ key, value }) => [key, value]));
    },
  },
});

i18n.use(FetchBackend);
i18n.use(initReactI18next);
