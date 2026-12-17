/** Ashwing plugin API. Add `/// <reference path="phoenix.d.ts" />` to a plugin. */

declare namespace PhoenixPatcher {
  type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };
  type Platform = "linux" | "windows" | "macos";

  interface Logger {
    (message: unknown): void;
    debug(...values: unknown[]): void;
    info(...values: unknown[]): void;
    warn(...values: unknown[]): void;
    error(...values: unknown[]): void;
  }

  interface Stores {
    /** Runs a read-only SQL query over Phoenix's local cache; at most 10,000 rows. */
    sql<Row = Record<string, unknown>>(query: string, ...args: unknown[]): Promise<Row[]>;
  }

  interface Storage {
    get<T = unknown>(key: string, fallback?: T): T | undefined;
    set(key: string, value: unknown): void;
    remove(key: string): boolean;
    delete(key: string): boolean;
    keys(): string[];
    clear(): void;
    all(): Record<string, unknown>;
  }

  interface HttpOptions {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    timeout?: number;
  }

  interface HttpResponse {
    status?: number;
    body?: string;
    error?: string;
  }

  interface HttpJsonResponse extends HttpResponse {
    json?: unknown;
  }

  interface FetchInit {
    method?: string;
    headers?: Record<string, string>;
    /** Non-string bodies are sent as JSON. */
    body?: string | object;
    timeout?: number;
  }

  interface FetchResponse {
    readonly status: number;
    readonly ok: boolean;
    text(): string;
    json<T = unknown>(): T;
  }

  type RawHookResult =
    | void
    | null
    | { action: "pass" }
    | { action: "drop" }
    | { action: "modify"; payload: unknown };

  interface CurrentUser {
    id: string;
    username?: string;
    discriminator?: string;
    global_name?: string | null;
    avatar?: string | null;
    bot?: boolean;
    [key: string]: unknown;
  }

  interface GatewayMessage {
    id: string;
    channel_id: string;
    content?: string;
    author?: Record<string, unknown>;
    guild_id?: string;
    member?: Record<string, unknown>;
    mentions?: Record<string, unknown>[];
    [key: string]: unknown;
  }

  interface MessageDelete {
    id: string;
    channel_id: string;
    guild_id?: string;
  }

  interface MessageDeleteBulk {
    ids: string[];
    channel_id: string;
    guild_id?: string;
  }

  interface GatewayGuild {
    id: string;
    emojis?: Record<string, unknown>[];
    channels?: Record<string, unknown>[];
    [key: string]: unknown;
  }

  interface GuildEmojisUpdate {
    guild_id: string;
    emojis: Record<string, unknown>[];
  }

  interface ReadyPayload {
    v: number;
    user: CurrentUser;
    session_id: string;
    [key: string]: unknown;
  }

  interface VoiceStateUpdatePayload {
    guild_id: string | null;
    channel_id: string | null;
    self_mute: boolean;
    self_deaf: boolean;
    self_video?: boolean;
    flags?: number;
    preferred_region?: string | null;
    preferred_regions?: string[];
    [key: string]: unknown;
  }

  interface GatewaySignal<P = unknown> {
    readonly event: string;
    readonly topic: string;
    readonly afterTopic: string;
  }

  interface GatewayHooks<P = unknown> {
    before?(payload: P): false | P | void | Promise<false | P | void>;
    after?(payload: P, ok: boolean): void;
  }

  interface Gateway {
    readonly ready: GatewaySignal<ReadyPayload>;
    readonly userUpdate: GatewaySignal<CurrentUser>;
    readonly messageCreate: GatewaySignal<GatewayMessage>;
    readonly messageUpdate: GatewaySignal<GatewayMessage>;
    readonly messageDelete: GatewaySignal<MessageDelete>;
    readonly messageDeleteBulk: GatewaySignal<MessageDeleteBulk>;
    readonly guildCreate: GatewaySignal<GatewayGuild>;
    readonly guildEmojisUpdate: GatewaySignal<GuildEmojisUpdate>;
    readonly messageReactionAdd: GatewaySignal<Record<string, unknown>>;
    readonly messageReactionRemove: GatewaySignal<Record<string, unknown>>;
    readonly messageReactionRemoveAll: GatewaySignal<Record<string, unknown>>;
    readonly typingStart: GatewaySignal<Record<string, unknown>>;
    readonly presenceUpdate: GatewaySignal<Record<string, unknown>>;
    readonly voiceStateUpdate: GatewaySignal<Record<string, unknown>>;
    readonly channelCreate: GatewaySignal<Record<string, unknown>>;
    readonly channelUpdate: GatewaySignal<Record<string, unknown>>;
    readonly channelDelete: GatewaySignal<Record<string, unknown>>;
    readonly guildMemberAdd: GatewaySignal<Record<string, unknown>>;
    readonly guildMemberUpdate: GatewaySignal<Record<string, unknown>>;
    readonly guildMemberRemove: GatewaySignal<Record<string, unknown>>;
    readonly guildMembersChunk: GatewaySignal<Record<string, unknown>>;
    readonly threadCreate: GatewaySignal<Record<string, unknown>>;
    readonly threadUpdate: GatewaySignal<Record<string, unknown>>;
    readonly threadDelete: GatewaySignal<Record<string, unknown>>;
    readonly interactionCreate: GatewaySignal<Record<string, unknown>>;
    /** Any other camelCase gateway event exposed by the Phoenix observer registry. */
    event<P = unknown>(name: string): GatewaySignal<P>;
    /** Registers a before hook for a typed signal or gateway event name. */
    before<P = unknown>(event: GatewaySignal<P> | string, listener: (payload: P) => false | P | void | Promise<false | P | void>): boolean;
    /** Registers an observation-only after hook for a typed signal or gateway event name. */
    after<P = unknown>(event: GatewaySignal<P> | string, listener: (payload: P, ok: boolean) => void): boolean;
    /** Alias of `after`. */
    on<P = unknown>(event: GatewaySignal<P> | string, listener: (payload: P, ok: boolean) => void): boolean;
    /** Hooks outgoing presence updates (opcode 3). */
    onSend(op: 3, listener: (payload: Record<string, unknown>) => false | Record<string, unknown> | void | Promise<false | Record<string, unknown> | void>): () => boolean;
    /** Hooks outgoing voice state updates (opcode 4). */
    onSend(op: 4, listener: (payload: VoiceStateUpdatePayload) => false | VoiceStateUpdatePayload | void | Promise<false | VoiceStateUpdatePayload | void>): () => boolean;
    /** Hooks outgoing websocket commands by numeric opcode; opcodes 2 and 6 are never exposed. */
    onSend<P = unknown>(op: number, listener: (payload: P) => false | P | void | Promise<false | P | void>): () => boolean;
    /** Injects a fabricated inbound event through a verified platform seam; requires `gateway`. */
    emit(name: string, payload?: unknown): boolean;
  }

  interface GatewaySendEvent {
    /** Serialized outbound gateway JSON text. */
    frame: string;
    /** Native serializer context, when exposed by the platform seam. */
    ctx?: unknown;
  }

  interface GatewaySend {
    /** Observes raw serialized outbound frames on the Windows serializer seam; experimental drop support. */
    onSend(listener: (event: GatewaySendEvent) => { action: "drop" | "pass" } | void): boolean;
  }

  interface UiRowBase {
    key: string;
    label?: string;
    description?: string;
    /** Dynamic-settings key that must be truthy for this row to be shown. */
    visibleIf?: string;
    /** Hide the row without removing its persisted definition. */
    hidden?: boolean;
  }

  type UiRowDefinition =
    | (UiRowBase & { type?: "switch"; checked?: boolean })
    | (UiRowBase & { type: "button" | "text" })
    | (UiRowBase & {
        type: "select";
        options: { value: string; label?: string }[];
        value?: string;
      })
    | (UiRowBase & {
        type: "input";
        inputType?: "text" | "number" | "secret";
        multiline?: boolean;
        value?: string | number;
        min?: number;
        max?: number;
        step?: number;
      });

  type UiPageIcon = "ashwing" | "plugins" | "themes" | "updater" | "changelog" | "cloud" | "backup";
  /** Exact bundled markup from iconSvg, not arbitrary SVG or a path. */
  type UiPageSvg = string & { readonly __ashwingPageSvg: unique symbol };

  type UiRowPatch = Partial<{
    /** Page headers only. Pass null to remove the icon. */
    icon: UiPageIcon | UiPageSvg | null;
    label: string;
    description: string;
    checked: boolean;
    value: string | number;
    options: { value: string; label?: string }[];
    inputType: "text" | "number" | "secret";
    multiline: boolean;
    min: number | null;
    max: number | null;
    step: number | null;
    visibleIf: string | null;
    hidden: boolean | null;
  }>;

  interface UiPageDefinition {
    key: string;
    title: string;
    description?: string;
    /** Optional bundled icon. Text-only renderers still show the title. */
    icon?: UiPageIcon | UiPageSvg;
  }

  interface Ui {
    /** Returns the bundled currentColor SVG, or null without UI access. */
    iconSvg(name: UiPageIcon): UiPageSvg | null;
    addRow(definition: UiRowDefinition): boolean;
    updateRow(key: string, patch: UiRowPatch): boolean;
    removeRow(key: string): boolean;
    addPage(definition: UiPageDefinition): boolean;
    /** Opens a discord:// URL, or an http(s) URL when the plugin has the `http` permission. */
    openUrl(url: string): boolean;
    /** Copies text to the system clipboard; requires the `ui` permission and returns false when unavailable or denied. */
    copy(text: string): boolean;
    /** Shows a transient toast overlay near the client window for a few seconds;
     * requires the `ui` permission. Windows only for now — returns false where no
     * overlay renderer is registered. */
    toast(text: string): boolean;
  }

  interface UiEvent {
    type: "switch" | "button" | "select" | "input";
    checked?: boolean;
    value?: string | number;
  }

  interface SettingBase {
    title: string;
    description?: string;
    /** Another setting key in the same schema, or a JavaScript predicate over the live values object. */
    visibleIf?: string | ((values: Record<string, unknown>) => boolean);
  }

  type SettingSpec =
    | (SettingBase & { type: "switch"; default?: boolean; onChange?(value: boolean): void })
    | (SettingBase & { type: "text"; default?: string; multiline?: boolean; onChange?(value: string): void })
    | (SettingBase & { type: "secret"; default?: string; onChange?(value: string): void })
    | (SettingBase & {
        type: "select";
        options: readonly { value: string; label?: string }[];
        default?: string;
        onChange?(value: string): void;
      })
    | (SettingBase & {
        type: "multiselect";
        options: readonly { value: string; label?: string }[];
        default?: readonly string[];
        onChange?(value: string[]): void;
      })
    | (SettingBase & { type: "number"; default?: number; min?: number; max?: number; step?: number; onChange?(value: number): void })
    | (SettingBase & { type: "button"; onPress?(): void })
    | (SettingBase & { type: "notice"; variant?: "danger" });

  type SettingValue<S> = S extends { type: "switch" }
    ? boolean
    : S extends { type: "select" | "multiselect"; options: readonly { value: infer V }[] }
      ? S extends { type: "select" } ? V : V[]
      : S extends { type: "text" | "secret" }
        ? string
        : S extends { type: "number" }
          ? number
          : never;

  type SettingValues<S extends Record<string, SettingSpec>> = {
    -readonly [K in keyof S as S[K] extends { type: "button" | "notice" } ? never : K]: SettingValue<S[K]>;
  };


  interface RequestFilter {
    /** Case-insensitive HTTP method filter, checked by the runtime. */
    method?: string;
    /** Prefix match on the API-relative path, checked by the runtime. */
    pathPrefix?: string;
    /** Suffix match on the API-relative path, checked by the runtime. */
    pathSuffix?: string;
    /** Substring match on the API-relative path, checked by the runtime. */
    pathIncludes?: string;
  }

  interface InterceptedRequest {
    readonly method: string;
    /** API-relative path with the version prefix and query stripped. */
    readonly path: string;
    /** Original API target, including the version prefix and query string. */
    readonly target: string;
    /** Raw query string without the leading `?`; empty when absent. */
    readonly query: string;
    readonly body: string;
    /** Exact base64 body, present when the hooked body is not valid UTF-8. */
    readonly bodyBase64?: string;
    /** True when `body` is the JSON payload part of a multipart attachment request. */
    readonly multipart?: boolean;
    json<T = unknown>(): T | null;
  }

  interface InterceptedResponse {
    readonly method: string;
    /** API-relative path with the version prefix and query stripped. */
    readonly path: string;
    /** Original API target, including the version prefix and query string. */
    readonly target: string;
    /** Raw query string without the leading `?`; empty when absent. */
    readonly query: string;
    readonly status: number;
    readonly statusText: string;
    /** Lower-case response headers. Repeated headers are arrays. */
    readonly headers: Record<string, string | string[]>;
    /** Best-effort UTF-8 response body. Chunked transfer coding and gzip/deflate/Brotli/Zstandard are decoded when possible. */
    readonly body: string;
    /** Exact base64 body, present when the decoded body is not valid UTF-8. */
    readonly bodyBase64?: string;
    json<T = unknown>(): T | null;
  }

  interface SyntheticResponse {
    /** HTTP status code; defaults to 200. */
    status?: number;
    /** Reason phrase; CR/LF are rejected. */
    statusText?: string;
    /** Response headers. Framing/encoding headers are controlled by Phoenix. */
    headers?: Record<string, string | string[]>;
    /** Response body. Objects are JSON-serialized by the JavaScript bridge. */
    body?: string | object;
    /** Exact binary response body; takes precedence over body. */
    bodyBase64?: string;
  }

  interface RequestModification {
    /** Replacement body. Objects are JSON-serialized by the JavaScript bridge. */
    body?: string | object;
    /** Exact binary replacement body; takes precedence over body. */
    bodyBase64?: string;
    /** Replacement HTTP method among the hooked standard Discord API methods. */
    method?: string;
    /** Replacement API-relative path. `/auth` and `/oauth2` rewrites are rejected. */
    path?: string;
    /** Replacement raw query string without the leading `?`. */
    query?: string;
    /** Header edits. Null deletes a header; arrays emit repeated headers. Session, host and framing headers are controlled by Phoenix. */
    headers?: Record<string, string | string[] | null>;
  }

  type RequestHookResult = false | RequestModification | { response: SyntheticResponse } | void;

  interface ResponseModification {
    /** Replacement HTTP status code, clamped to a three-digit status. */
    status?: number;
    /** Replacement reason phrase; CR/LF are rejected. */
    statusText?: string;
    /** Header edits. Null deletes a header; arrays emit repeated headers. Framing/encoding headers are controlled by Phoenix. */
    headers?: Record<string, string | string[] | null>;
    /** Replacement body. Objects are JSON-serialized by the JavaScript bridge. */
    body?: string | object;
    /** Exact binary replacement body; takes precedence over body. */
    bodyBase64?: string;
  }

  type ResponseHookResult = false | string | ResponseModification | void;

  interface Discord {
    /** Returns the current user cached from READY/USER_UPDATE, or null before sync. */
    me(): Promise<Record<string, unknown> | null>;
    /**
     * Intercepts complete outgoing Discord API requests. `/auth/*` and
     * `/oauth2/*` are never exposed. Handlers may return a Promise. Returning
     * `{response}` creates an experimental synthetic response on macOS; its
     * delivery can be delayed because Phoenix cannot wake the HTTP reader
     * directly. Use interceptResponse for mutation of real responses.
     */
    onRequest(filter: RequestFilter, handler: (req: InterceptedRequest) => RequestHookResult | Promise<RequestHookResult>): () => boolean;
    /**
     * Observes complete inbound Discord API responses correlated with hooked
     * requests. Observation-only: return values do not modify the response.
     */
    onResponse(filter: RequestFilter, handler: (res: InterceptedResponse) => void): () => boolean;
    /**
     * Mutates a complete inbound Discord API response on macOS. Split
     * responses are buffered until complete, so subscribed endpoints incur
     * buffering latency. Responses over the implementation cap and unsupported
     * binary payloads pass through unchanged. Return undefined/null to pass or
     * false to drop the response after the server has already processed the
     * request; the client request may hang or time out. Handlers may return a
     * Promise, but the transport waits at most two seconds before passing the
     * original response.
     */
    interceptResponse(filter: RequestFilter, handler: (res: InterceptedResponse) => ResponseHookResult | Promise<ResponseHookResult>): () => boolean;
  }

  interface LocalMessageOptions {
    author?: string;
    guildId?: string;
    /** Discord embed objects, rendered natively (verified: color bar, markdown,
     * inline field grid, author, footer). image/thumbnail objects REQUIRE explicit
     * width/height or the renderer skips them silently. */
    embeds?: unknown[];
    /** Snowflake override for the injected message. Prefer afterId. */
    id?: string;
    /** Positions the note right after this message (snowflake+1, computed
     * natively since u64 ids exceed JS number precision): the client sorts
     * messages by id, so the note renders mid-history instead of at the end. */
    afterId?: string;
  }

  interface MessageSendContext {
    readonly channelId: string | null;
    readonly currentUserId: string | null;
    reply(text: string): string;
  }

  interface MessageSubmitEvent {
    /** Jump-table index of the submit variant. */
    kind?: number;
    /** Discriminant byte read from the op object. */
    kindByte?: number;
    /** Best-effort text extraction; may be empty or imprecise. */
    content: string;
    /** Every plausible UTF-8 field found in the op object. */
    candidates: string[];
    /** Op object address for correlation/debugging on the native ops-chat seam. */
    op?: unknown;
    /** `rest` when reconstructed from a correlated `/interactions` REST request. */
    source?: string;
    /** Bounded interaction metadata exposed by the REST transport seam. */
    interaction?: {
      type?: unknown;
      applicationId?: unknown;
      commandId?: unknown;
      commandType?: unknown;
      name?: string;
      options?: unknown;
    };
  }

  interface CommandInvokeEvent {
    /** Jump-table index of the submit variant. */
    kind?: number;
    /** Discriminant byte read from the op object. */
    kindByte?: number;
    /** Best-effort command text extraction; may be empty or imprecise. */
    command: string;
    /** Every plausible UTF-8 field found in the op object. */
    candidates: string[];
    /** Op object address for correlation/debugging. */
    op?: unknown;
  }

  interface CommandOption {
    name: string;
    description?: string;
    type?: "text" | "string" | "integer" | "number" | "boolean" | "user" | "channel" | "role" | "mentionable" | "attachment";
    required?: boolean;
    choices?: { name: string; value: string | number }[];
    minValue?: number;
    maxValue?: number;
    minLength?: number;
    maxLength?: number;
  }

  interface MessageEditContext extends MessageSendContext {
    readonly messageId: string | null;
    /** Cached pre-edit message when the local cache saw it. */
    readonly message?: Record<string, unknown> | null;
  }

  interface CommandContext extends MessageSendContext {
    options?: Record<string, string | number | boolean>;
    subcommand?: string[];
  }

  interface CommandInfo {
    name: string;
    description: string;
    plugin: string;
    /** Option metadata supplied at registration, when present. */
    options?: CommandOption[];
    /** Subcommand metadata supplied at registration, when present. */
    subcommands?: unknown[];
  }

  interface ScheduledTask {
    id: string;
    plugin_id: string;
    topic: string;
    payload: unknown;
    run_at_ms: number;
    repeat_ms?: number;
    created_at_ms: number;
  }

  interface SchedulerEvent {
    id: string;
    plugin: string;
    topic: string;
    payload: unknown;
    run_at_ms: number;
    repeat_ms?: number;
  }

  interface ScheduleDefinition {
    id?: string;
    topic: string;
    payload?: unknown;
    delay_ms?: number;
    at_ms?: number;
    repeat_ms?: number;
  }

  interface SchedulerResult {
    ok?: boolean;
    task?: ScheduledTask;
    cancelled?: boolean;
    tasks?: ScheduledTask[];
    error?: string;
  }

  interface Scheduler {
    schedule(definition: ScheduleDefinition): SchedulerResult;
    after(delayMs: number, topic: string, payload?: unknown): SchedulerResult;
    every(repeatMs: number, topic: string, payload?: unknown): SchedulerResult;
    cancel(id: string): SchedulerResult;
    list(): SchedulerResult;
    on(topic: string, listener: (event: SchedulerEvent) => void): boolean;
  }

  interface Commands {
    /** Registers a transport-level slash command; Discord autocomplete UI integration is not present yet. */
    register(options: {
      name: string;
      description?: string;
      options?: CommandOption[];
      subcommands?: { name: string; description?: string; options?: CommandOption[]; subcommands?: { name: string; description?: string; options?: CommandOption[] }[] }[];
      execute(args: string, ctx: CommandContext): string | { content: string } | void | Promise<string | { content: string } | void>;
    }): () => void;
    /** Lists commands registered by every loaded plugin. */
    list(): CommandInfo[];
    /** Observes native slash-command submissions on the Windows ops-chat seam or macOS REST interactions seam; experimental drop support. */
    onInvoke(listener: (event: CommandInvokeEvent) => { action: "drop" | "pass" } | void): boolean;
  }

  interface Messages {
    /** Convenience inbound before-hook for MESSAGE_CREATE. */
    beforeCreate(listener: (message: GatewayMessage) => false | GatewayMessage | void | Promise<false | GatewayMessage | void>): boolean;
    /** Convenience inbound after-hook for MESSAGE_CREATE. */
    afterCreate(listener: (message: GatewayMessage, ok: boolean) => void): boolean;
    /** Convenience inbound before-hook for MESSAGE_UPDATE. */
    beforeUpdate(listener: (message: GatewayMessage) => false | GatewayMessage | void | Promise<false | GatewayMessage | void>): boolean;
    /** Convenience inbound after-hook for MESSAGE_UPDATE. */
    afterUpdate(listener: (message: GatewayMessage, ok: boolean) => void): boolean;
    list<T = unknown>(channelId: string, limit?: number): T[];
    get<T = unknown>(channelId: string, messageId: string): T | null;
    channels(): string[];
    /** Queues a local-only message for the next gateway dispatch. Empty when unsupported. */
    addLocal(channelId: string, content: string, options?: LocalMessageOptions): string;
    /** Injects a local-only accessory note styled as a reply to `messageId`,
     * visually attaching it to that message (referenced from the message cache
     * when present). Returns the accessory's own message id for later
     * update/remove, or "" when not queued. Client-visible only — never sent. */
    addAccessory(channelId: string, messageId: string, content: string, options?: object): string;
    updateAccessory(channelId: string, accessoryId: string, content: string): boolean;
    removeAccessory(channelId: string, accessoryId: string): boolean;
    /** Hooks text message sends through the REST transport seam; multipart attachment sends are covered when their JSON payload fits the transport buffer, but file bytes are not exposed. */
    onSend(interceptor: (text: string, ctx: MessageSendContext) => string | false | void | Promise<string | false | void>): () => boolean;
    /** Observes raw Windows ops-chat submit dispatch; return `{action:"drop"}` to experimentally cancel. */
    onSubmit(listener: (event: MessageSubmitEvent) => { action: "drop" | "pass" } | void): boolean;
    /** Hooks JSON message edits through the REST transport seam; attachments are not covered. */
    onEdit(interceptor: (text: string, ctx: MessageEditContext) => string | false | void | Promise<string | false | void>): () => boolean;
    /** Hooks sticker message creates through the REST transport seam; return true to block the sticker. */
    onStickerPick(handler: (stickerId: string, ctx: MessageSendContext) => boolean | void | Promise<boolean | void>): () => boolean;
    updateLocal(message: Record<string, unknown> & { id: string; channel_id: string }): boolean;
    deleteLocal(channelId: string, id: string): boolean;
  }


  interface InstalledTheme {
    id: string;
    name: string;
    description?: string | null;
    authors: string[];
    active: boolean;
  }


  interface Native {
    load(path: string, sha256: string): number;
    call(library: number, name: string, argument?: string): string | undefined;
  }

  interface Themes {
    /** Live user-enabled theme ids/stylesheet names. */
    enabled(): string[];
    supported(): boolean;
    list(): InstalledTheme[];
    apply(id: string): boolean;
    setCss(css: string): boolean;
    clear(): boolean;
    reload(): boolean;
    quickCss(): string;
    openThemesDir(): boolean;
  }

  interface SettingWriteResult {
    ok?: boolean;
    error?: string;
  }

  interface Settings {
    get<T = unknown>(key: string, fallback?: T): T | undefined;
    /** Validates and persists one manifest or dynamic setting owned by this plugin. */
    set(key: string, value: unknown): SettingWriteResult;
    all(): Record<string, unknown>;
    define<const S extends Record<string, SettingSpec>>(schema: S): SettingValues<S>;
    requestRestart(): boolean;
    cancelRestart(): boolean;
  }

  type NotificationSeverity = "info" | "success" | "warning" | "error" | "progress" | "action_required";

  interface NotificationDefinition {
    title: string;
    body?: string;
    severity?: NotificationSeverity;
    category?: string;
    progress?: number;
    actions?: { id: string; label: string }[];
  }

  interface Notifications {
    notify(definition: NotificationDefinition): boolean;
    info(title: string, body?: string): boolean;
    success(title: string, body?: string): boolean;
    warning(title: string, body?: string): boolean;
    error(title: string, body?: string): boolean;
    progress(title: string, body: string | undefined, progress: number): boolean;
    actionRequired(title: string, body?: string): boolean;
    /** Subscribes to clicks on one action button from this plugin's notifications. */
    onAction(actionId: string, listener: (event: NotificationActionEvent) => RawHookResult | void): () => boolean;
  }

  interface NotificationActionEvent {
    notificationId: string;
    actionId: string;
    title: string;
    category: string;
  }

  interface LoggerNamespace {
    debug(message: unknown): void;
    info(message: unknown): void;
    warning(message: unknown): void;
    error(message: unknown): void;
  }

  interface Localization {
    language(): string;
    translate(key: string): string;
  }

  interface PluginHealth {
    id: string;
    name: string;
    version: string;
    enabled: boolean;
    required: boolean;
    state: string;
    category?: string;
    tags?: string[];
    permissions?: string[];
    issues?: string[];
  }

  interface Plugins {
    self(): PluginHealth | null;
    list(): PluginHealth[];
  }

  interface EventDispatchResult {
    action: "pass" | "drop" | "modify";
    payload?: unknown;
  }

  interface Events {
    on(topic: string, listener: (payload: unknown) => RawHookResult): boolean;
    off(topic: string, listener: (payload: unknown) => RawHookResult): boolean;
    emit(topic: string, payload?: unknown): EventDispatchResult;
  }

  interface Host {
    os(): string;
    arch(): string;
    version(): string;
    language(): string;
  }

  interface Api {
    readonly pluginId: string;
    readonly platform: Platform;
    readonly host: Host;
    readonly gateway: Gateway;
    readonly gatewaySend: GatewaySend;
    readonly discord: Discord;
    readonly storage: Storage;
    readonly ui: Ui;
    readonly settings: Settings;
    readonly messages: Messages;
    readonly commands: Commands;
    readonly scheduler: Scheduler;
    readonly stores: Stores;
    readonly themes: Themes;
    readonly native: Native;
    readonly notifications: Notifications;
    readonly logger: LoggerNamespace;
    readonly localization: Localization;
    readonly plugins: Plugins;
    readonly events: Events;
    readonly log: Logger;

    getConfig<T = Record<string, unknown>>(): T;
    on(topic: string, listener: (payload: unknown) => RawHookResult): boolean;
    on<P>(signal: GatewaySignal<P>, listener: (payload: P, ok: boolean) => void): boolean;
    off(topic: string, listener: (payload: unknown) => RawHookResult): boolean;
    once(topic: string, listener: (payload: unknown) => RawHookResult): boolean;
    hook<P>(signal: GatewaySignal<P>, hooks: GatewayHooks<P>): boolean;
    /** Synchronously feeds a client-local gateway event to Phoenix observers from inside a gateway hook. */
    dispatch<P>(signal: GatewaySignal<P>, payload: Partial<P>): boolean;
    /** Queues a synthetic client-local gateway event for the next real dispatch. */
    enqueue<P>(signal: GatewaySignal<P>, payload: Partial<P>): boolean;
    onUnload(listener: () => void): boolean;
    /** Runs when the cached signed-in user changes, including the first READY sync. */
    onAccountSwitch(handler: (userId: string) => void): () => boolean;
    http(url: string, options?: HttpOptions): HttpResponse;
    httpJson(url: string, options?: HttpOptions): HttpJsonResponse;
    /** HTTP API dispatched on a worker and resolved through the plugin runtime event loop. */
    fetch(url: string, init?: FetchInit): Promise<FetchResponse>;
    /** Resolves after `ms` milliseconds without blocking the plugin runtime thread. */
    sleep(ms: number): Promise<void>;
  }
}

declare const phoenix: PhoenixPatcher.Api;
