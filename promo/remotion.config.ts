import { Config } from '@remotion/cli/config';

// Use the Chromium headless shell that ships with this environment's Playwright;
// on another machine delete this line and Remotion downloads its own.
const shell = '/opt/pw-browsers/chromium_headless_shell-1243/chrome-headless-shell-linux64/chrome-headless-shell';
import fs from 'fs';
if (fs.existsSync(shell)) Config.setBrowserExecutable(shell);

Config.setVideoImageFormat('png');
Config.setCodec('h264');
Config.setCrf(14);
Config.setPixelFormat('yuv420p');
Config.setAudioBitrate('320k');
Config.setConcurrency(4);
Config.setChromiumOpenGlRenderer('angle');
