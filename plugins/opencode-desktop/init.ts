import plugin from "@opencode/plugin"
import ui from "@opencode/ui"
import { browserDestination, exactOrigin } from "./destination"

export default plugin.defineWindow((ctx) => {
  const layout = ctx.GetService("Layout")
  const system = ctx.GetService("System")
  const savedOrigin = ctx.GetService("Store").Value("delegrove-origin", "")
  const start = exactOrigin(savedOrigin.Get()) ?? ""
  const origin = ctx.CreateEditor(start)
  const session = ctx.CreateEditor("")

  function open() {
    // Revalidate at the time of the explicit button press, not only render.
    const dest = browserDestination(origin.Text(), session.Text())
    if (!dest) return
    savedOrigin.Set(exactOrigin(origin.Text())!)
    system.OpenExternal(dest)
  }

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
    description: "Open the Delegrove dashboard or a session link",
    render: () => ui.col({ gap: 12, pad: 16 }, [
      ui.text("Delegrove"),
      ui.text("Use your organization’s HTTPS address. Sign in normally in your system browser."),
      ui.field({ w: "full", key: "delegrove-origin", label: "Delegrove HTTPS address", editor: origin, placeholder: "https://delegrove.example.com", invalid: !!origin.Text() && !exactOrigin(origin.Text()) }),
      ui.text("Session link or UUID (optional)"),
      ui.field({ w: "full", key: "delegrove-session", label: "Delegrove session link or UUID", editor: session, placeholder: "Paste a Delegrove session link", invalid: !!session.Text() && !browserDestination(origin.Text(), session.Text()) }),
      ui.button({ key: "delegrove-open", text: "Open in browser", disabled: !browserDestination(origin.Text(), session.Text()), onPress: open }),
      ui.text("Live conversations open in the browser in this version. No credentials or conversation contents are stored here."),
    ]),
  })
})
