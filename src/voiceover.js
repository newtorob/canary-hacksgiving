import './load-env.js';
import { createWriteStream } from 'node:fs';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { ElevenLabsClient } from '@elevenlabs/elevenlabs-js';

export const DEFAULT_VOICE_ID = process.env.ELEVENLABS_VOICE_ID || 'JBFqnCBsd6RMkjVDRZzb'; // George (premade)
export const DEFAULT_MODEL_ID = process.env.ELEVENLABS_MODEL_ID || 'eleven_v4';

let cachedClient = null;

export function getElevenLabsClient() {
  if (!cachedClient) {
    // Reads ELEVENLABS_API_KEY automatically from process.env (loaded via src/load-env.js)
    cachedClient = new ElevenLabsClient();
  }
  return cachedClient;
}

/**
 * Synthesize a single voiceover segment to an MP3 file using ElevenLabs eleven_v4.
 * Supports request stitching (previousText / nextText) for seamless multi-beat narration.
 */
export async function synthesizeVoiceoverBeat({
  text,
  outputPath,
  voiceId = DEFAULT_VOICE_ID,
  modelId = DEFAULT_MODEL_ID,
  previousText,
  nextText,
}) {
  const client = getElevenLabsClient();
  const options = {
    text,
    modelId,
    outputFormat: 'mp3_44100_128',
    voiceSettings: {
      stability: 0.55,
      similarityBoost: 0.75,
    },
  };
  if (previousText) options.previousText = previousText;
  if (nextText) options.nextText = nextText;

  const audio = await client.textToSpeech.convert(voiceId, options);
  await pipeline(Readable.fromWeb(audio), createWriteStream(outputPath));
  return outputPath;
}
