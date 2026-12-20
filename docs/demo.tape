# The README demo: vhs docs/demo.tape  (https://github.com/charmbracelet/vhs)
# Writes docs/demo.gif. Runs offline on the bundled sample log and synthetic values only.

Output docs/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1200
Set Height 720
Set Padding 18
Set TypingSpeed 45ms
Set Theme { "name": "haveibeenartexed", "black": "#0c0c0e", "red": "#e5484d", "green": "#46a758", "yellow": "#ffc53d", "blue": "#0090ff", "magenta": "#8e4ec6", "cyan": "#05a2c2", "white": "#bbbbbb", "brightBlack": "#555555", "brightRed": "#ff6369", "brightGreen": "#63c172", "brightYellow": "#ffd666", "brightBlue": "#52a9ff", "brightMagenta": "#ab77dd", "brightCyan": "#3dbdd6", "brightWhite": "#ffffff", "background": "#0c0c0e", "foreground": "#ececec", "selection": "#333333", "cursor": "#e5484d" }

Env HAVEIBEENARTEXED_NO_UPDATE "1"

Hide
Type "clear" Enter
Show

Type "haveibeenartexed --offline --demo" Sleep 400ms Enter
Sleep 4s

Type "haveibeenartexed --offline 'hxxps://cdn.example[.]net/i/run.sh' 203.0.113.42" Sleep 400ms Enter
Sleep 4s

Type "haveibeenartexed --offline --sources | head -24" Sleep 400ms Enter
Sleep 5s
