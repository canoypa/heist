import {
  App,
  Notice,
  Plugin,
  PluginSettingTab,
  Setting,
  requestUrl,
} from "obsidian";

import {
  CALLBACK_ACTION,
  accessToken,
  beginLogin,
  finishLogin,
  normalizeServerUrl,
  type AuthState,
} from "./auth";

interface PluginData {
  auth: AuthState;
}

const DEFAULT_DATA: PluginData = { auth: { serverUrl: "" } };

export default class HeistPlugin extends Plugin {
  data: PluginData = structuredClone(DEFAULT_DATA);

  async onload() {
    // プラグインのデータ（トークンを含む）は .obsidian/plugins の中にあり、同期の対象には入れない。
    this.data = Object.assign(
      structuredClone(DEFAULT_DATA),
      await this.loadData(),
    );

    this.registerObsidianProtocolHandler(CALLBACK_ACTION, async (params) => {
      try {
        await finishLogin(this.data.auth, params);
        await this.saveData(this.data);
        new Notice("Heist にログインしました");
      } catch (error) {
        await this.saveData(this.data);
        new Notice(String(error instanceof Error ? error.message : error));
      }
    });

    this.addCommand({
      id: "login",
      name: "ログイン",
      callback: () => this.login(),
    });
    this.addCommand({
      id: "check",
      name: "接続を確かめる",
      callback: () => this.check(),
    });
    this.addCommand({
      id: "logout",
      name: "ログアウト",
      callback: () => this.logout(),
    });
    this.addSettingTab(new HeistSettingTab(this.app, this));
  }

  async login() {
    try {
      const url = await beginLogin(this.data.auth);
      await this.saveData(this.data);
      window.open(url);
    } catch (error) {
      new Notice(String(error instanceof Error ? error.message : error));
    }
  }

  async logout() {
    this.data.auth.tokens = undefined;
    this.data.auth.pending = undefined;
    await this.saveData(this.data);
    new Notice("Heist からログアウトしました");
  }

  async check() {
    const token = await accessToken(this.data.auth);
    await this.saveData(this.data);
    if (!token) {
      new Notice("ログインしていません");
      return;
    }
    const response = await requestUrl({
      url: `${normalizeServerUrl(this.data.auth.serverUrl)}/sync/whoami`,
      headers: { Authorization: `Bearer ${token}` },
      throw: false,
    });
    new Notice(
      response.status === 200
        ? "接続できました"
        : `接続できませんでした（${response.status}）`,
    );
  }
}

class HeistSettingTab extends PluginSettingTab {
  constructor(
    app: App,
    private plugin: HeistPlugin,
  ) {
    super(app, plugin);
  }

  display() {
    const { containerEl } = this;
    containerEl.empty();
    const auth = this.plugin.data.auth;

    new Setting(containerEl)
      .setName("サーバーの URL")
      .setDesc("同期の Worker の URL（例: https://obsidian.sasazono.com）")
      .addText((text) =>
        text.setValue(auth.serverUrl).onChange(async (value) => {
          auth.serverUrl = normalizeServerUrl(value);
          await this.plugin.saveData(this.plugin.data);
        }),
      );

    new Setting(containerEl)
      .setName("ログイン")
      .setDesc(auth.tokens ? "ログインしています" : "ログインしていません")
      .addButton((button) =>
        button
          .setButtonText("ログイン")
          .setCta()
          .onClick(() => this.plugin.login()),
      )
      .addButton((button) =>
        button.setButtonText("ログアウト").onClick(async () => {
          await this.plugin.logout();
          this.display();
        }),
      )
      .addButton((button) =>
        button
          .setButtonText("接続を確かめる")
          .onClick(() => this.plugin.check()),
      );
  }
}
