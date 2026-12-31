import plugin from "@opencode/plugin"
import ui from "@opencode/ui"
import { browserDestination, exactOrigin, conversationDestination, pairingBrowserDestination } from "./destination"
import { newConversation, receiveConversation, pairingRequest, closeConversation, type Conversation } from "./conversation"

export default plugin.defineWindow((ctx) => {
  const layout = ctx.GetService("Layout")
  const system = ctx.GetService("System")
  const app = ctx.GetService("App")
  const ws = ctx.GetService("WebSocket")
  const savedOrigin = ctx.GetService("Store").Value("delegrove-origin", "")
  const start = exactOrigin(savedOrigin.Get()) ?? ""
  const origin = ctx.CreateEditor(start)
  const session = ctx.CreateEditor("")
  const changed = ctx.CreateSignal()
  type Socket = ReturnType<typeof ws.Connect>
  let active: { socket: Socket; origin: string; sessionId: string; deadline: number; sent: boolean } | undefined
  let conversation: Conversation | undefined
  let disposed = false

  function clear(keepGap = false) {
    const old = active
    active = undefined
    if (conversation && !(keepGap && conversation.status === "gap")) conversation = closeConversation(conversation)
    if (old) old.socket.Close()
    if (!disposed) changed.Fire()
  }

  function visible() {
    return !disposed && layout.PanelState("launcher") === "visible"
  }

  function current() {
    const target = conversationDestination(origin.Text(), session.Text())
    return !!active && visible() && target?.origin === active.origin && target.sessionId === active.sessionId &&
      system.Now() < active.deadline
  }

  function open() {
    const dest = browserDestination(origin.Text(), session.Text())
    if (!dest) return
    clear()
    savedOrigin.Set(exactOrigin(origin.Text())!)
    system.OpenExternal(dest)
  }

  function approveInBrowser() {
    if (!current() || !active || conversation?.status !== "challenge" || !conversation.challengeId) return
    const dest = pairingBrowserDestination(active.origin, conversation.challengeId)
    if (dest) system.OpenExternal(dest)
  }

  function connect() {
    if (!visible()) return
    const target = conversationDestination(origin.Text(), session.Text())
    if (!target || active) return
    savedOrigin.Set(target.origin)
    conversation = newConversation(target.sessionId)
    try {
      const socket = ws.Connect(target.socket, { protocols: ["delegrove.desktop.v1"] })
      const attempt = {socket, origin:target.origin, sessionId:target.sessionId, deadline:system.Now()+10000, sent:false}
      active = attempt
      socket.Opened.Connect(() => {
        if (active !== attempt) return
        if (!current() || !conversation || attempt.sent) return clear()
        // The only native application frame is the read-only pairing request.
        attempt.sent = true
        attempt.deadline = system.Now()+10000
        if (!socket.Send(pairingRequest(conversation))) clear()
      })
      socket.Message.Connect(msg => {
        if (active !== attempt) return
        if (!current() || !conversation || !attempt.sent || msg.binary || typeof msg.text !== "string") return clear()
        const previous = conversation.status
        conversation = receiveConversation(conversation, msg.text)
        if (conversation.status === "closed" || conversation.status === "gap") return clear(conversation.status === "gap")
        if (previous === "waiting" && conversation.status === "challenge") {
          attempt.deadline = system.Now() + conversation.expiresIn!*1000
        } else if (previous === "challenge" && conversation.status === "approved") {
          // Use the checked DB-clock remaining lifetime, not a local
          // guess or a reusable native token.
          attempt.deadline = system.Now()+conversation.expiresIn!*1000
        }
        changed.Fire()
      })
      socket.Error.Connect(() => { if (active === attempt) clear() })
      socket.Closed.Connect(() => { if (active === attempt) clear() })
      // Panel hide/switch does not have a dedicated lifecycle signal. Check
      // host panel state even when no frames arrive; never retain hidden chat.
      task.spawn(async () => {
        while (active === attempt && !disposed) {
          await task.wait(0.25)
          if (active === attempt && !current()) clear()
        }
      })
    } catch { clear() }
    changed.Fire()
  }

  origin.Changed.Connect(() => { if (active) clear() })
  session.Changed.Connect(() => { if (active) clear() })
  app.RouteChanged.Connect(() => { if (active) clear() })
  app.VisibilityChanged.Connect(shown => { if (!shown && active) clear() })
  ctx.Disposing.Connect(() => { disposed = true; clear() })

  ctx.AddCommand({
    id: "open",
    title: "Delegrove: Open launcher",
    run: () => layout.OpenPanel("launcher"),
  })
  ctx.AddTitlebarItem({
    id: "launcher",
    alwaysInTitlebar: true,
    show: () => ({ label: "Delegrove" }),
    run: () => layout.OpenPanel("launcher"),
  })
  ctx.AddPanel({
    id: "launcher",
    title: "Delegrove",
    description: "Open Delegrove or pair a read-only conversation",
    transient: true,
    onClose: () => clear(),
    render: () => {
      // Render only the currently visible, exact and unexpired attempt.
      const display = current() ? conversation : undefined
      const ended = conversation?.status === "closed" || conversation?.status === "gap"
      return ui.col({ gap: 12, pad: 16, scrollY: true }, [
        ui.text("Delegrove"),
        ui.text("Use your organization’s HTTPS address. Sign in normally in your system browser."),
        ui.field({ w: "full", key: "delegrove-origin", label: "Delegrove HTTPS address", editor: origin, placeholder: "https://delegrove.example.com", invalid: !!origin.Text() && !exactOrigin(origin.Text()) }),
        ui.text("Session link or UUID (optional for the browser)"),
        ui.field({ w: "full", key: "delegrove-session", label: "Delegrove session link or UUID", editor: session, placeholder: "Paste a Delegrove session link", invalid: !!session.Text() && !browserDestination(origin.Text(), session.Text()) }),
        ui.button({ key: "delegrove-open", text: "Open in browser", disabled: !browserDestination(origin.Text(), session.Text()), onPress: open }),
        ui.button({ key: "delegrove-connect", text: "Connect read-only chat", disabled: !!active || !conversationDestination(origin.Text(), session.Text()), onPress: connect }),
        ...(active ? [ui.button({ key:"delegrove-disconnect", text:"Disconnect and clear", onPress:()=>clear() })] : []),
        ...(!display && ended ? [ui.text(conversation?.status === "gap" ? "History is no longer available. Open the browser for current status." : "Disconnected. Connect again and approve a new connection.")] : []),
        ...(display?.status === "waiting" ? [ui.text("Waiting for secure pairing…")] : []),
        ...(display?.status === "challenge" ? [
          ui.text("Compare this code in your signed-in browser. Approve only the intended session.", {wrap:true}),
          ui.text(display.code!, {key:"delegrove-comparison", mono:true, size:22}),
          ui.button({key:"delegrove-approve",text:"Review connection in browser",onPress:approveInBrowser}),
        ] : []),
        ...(display?.status === "approved" ? [
          ui.text("Authorized conversation • completed assistant replies"),
          ...(display.trimmed ? [ui.text("Earlier replies have been trimmed from this local view.")] : []),
          ...display.replies.map(r=>ui.col({gap:4,key:"delegrove-reply-"+r.sequence},[
            ui.text(r.redacted ? "Assistant (redacted)" : "Assistant"),
            ui.text(r.text,{wrap:true}),
          ])),
        ] : []),
        ui.text("Experimental read-only view. No credentials or conversation contents are stored here. Use the browser for commands and permissions."),
      ])
    },
  })
})
