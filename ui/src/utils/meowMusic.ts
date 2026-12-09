// Cozy Retro-98 Web Audio Engine for MeowSec 98
// Pure Web Audio API (zero external audio files, works 100% offline in MeowSec.exe).
// 1) Sparkling pastel startup chime + gentle looping 8-bar music-box BGM
// 2) Crisp cute retro-98 tactile click SFX on every click across the app

const NOTE_FREQ: Record<string, number> = {
  C3: 130.81, D3: 146.83, E3: 164.81, F3: 174.61, G3: 196.0, A3: 220.0, Bb3: 233.08, B3: 246.94,
  C4: 261.63, D4: 293.66, E4: 329.63, F4: 349.23, G4: 392.0, A4: 440.0, Bb4: 466.16, B4: 493.88,
  C5: 523.25, D5: 587.33, E5: 659.25, F5: 698.46, G5: 783.99, A5: 880.0, Bb5: 932.33, B5: 987.77,
  C6: 1046.5, D6: 1174.66, E6: 1318.51, F6: 1396.91, G6: 1567.98,
};

// 8-bar cozy pastel musicbox melody (64 eighth-note steps @ 96 BPM -> ~20s seamless loop)
const MELODY_STEPS: Array<string | null> = [
  // Bar 1 (Fmaj7)
  'A5', null, 'C6', null, 'F6', null, 'E6', 'C6',
  // Bar 2 (Dm7)
  'D6', null, 'A5', null, 'F5', null, 'A5', null,
  // Bar 3 (Bbmaj7)
  'Bb5', null, 'D6', null, 'C6', null, 'A5', 'G5',
  // Bar 4 (C7sus4 -> C7)
  'A5', null, 'G5', null, 'E5', null, 'G5', null,
  // Bar 5 (Am7)
  'C6', null, 'E6', null, 'G6', null, 'E6', 'D6',
  // Bar 6 (Dm7)
  'C6', null, 'A5', null, 'F5', null, 'D5', 'F5',
  // Bar 7 (Gm7)
  'G5', null, 'Bb5', null, 'D6', null, 'C6', 'Bb5',
  // Bar 8 (C9 -> turnaround)
  'A5', null, 'G5', 'F5', 'G5', null, null, null,
];

// One warm chord pad per bar (every 8 steps)
const BAR_CHORDS: Array<{ bass: string; notes: string[] }> = [
  { bass: 'F3', notes: ['F4', 'A4', 'C5', 'E5'] },
  { bass: 'D3', notes: ['D4', 'F4', 'A4', 'C5'] },
  { bass: 'Bb3', notes: ['D4', 'F4', 'A4', 'Bb4'] },
  { bass: 'C3', notes: ['E4', 'G4', 'Bb4', 'C5'] },
  { bass: 'A3', notes: ['C4', 'E4', 'G4', 'A4'] },
  { bass: 'D3', notes: ['D4', 'F4', 'A4', 'C5'] },
  { bass: 'G3', notes: ['D4', 'F4', 'G4', 'Bb4'] },
  { bass: 'C3', notes: ['E4', 'G4', 'Bb4', 'D5'] },
];

class MeowMusicEngine {
  private ctx: AudioContext | null = null;
  private bgmGain: GainNode | null = null;
  private sfxGain: GainNode | null = null;
  private filter: BiquadFilterNode | null = null;
  private delayNode: DelayNode | null = null;
  private delayFeedback: GainNode | null = null;
  private delayWet: GainNode | null = null;

  private loopTimer: number | null = null;
  private chimeTimeout: number | null = null;
  private stepIdx = 0;
  private isPlaying = false;
  private volume = 0.42;
  private nightMode = false;
  private lastClickMs = 0;

  private ensureContext(): AudioContext | null {
    if (typeof window === 'undefined') return null;
    if (!this.ctx) {
      const AudioCtx =
        window.AudioContext ||
        (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
      if (!AudioCtx) return null;

      this.ctx = new AudioCtx();
      this.filter = this.ctx.createBiquadFilter();
      this.filter.type = 'lowpass';
      this.filter.frequency.value = this.nightMode ? 1750 : 2900;
      this.filter.Q.value = 0.6;

      this.bgmGain = this.ctx.createGain();
      this.bgmGain.gain.value = this.volume * 0.48;

      // Separate SFX bus so click sounds still work even if BGM is muted
      this.sfxGain = this.ctx.createGain();
      this.sfxGain.gain.value = Math.max(0.18, this.volume * 0.72);
      this.sfxGain.connect(this.ctx.destination);

      // Soft dreamy echo for BGM & chime
      this.delayNode = this.ctx.createDelay(1.0);
      this.delayNode.delayTime.value = 0.24;
      this.delayFeedback = this.ctx.createGain();
      this.delayFeedback.gain.value = 0.2;
      this.delayWet = this.ctx.createGain();
      this.delayWet.gain.value = 0.22;

      this.filter.connect(this.bgmGain);
      this.filter.connect(this.delayNode);
      this.delayNode.connect(this.delayFeedback);
      this.delayFeedback.connect(this.delayNode);
      this.delayNode.connect(this.delayWet);
      this.delayWet.connect(this.bgmGain);

      this.bgmGain.connect(this.ctx.destination);
    }
    return this.ctx;
  }

  private playTone(
    freq: number,
    startTime: number,
    duration: number,
    peakGain: number,
    type: OscillatorType = 'sine',
    attack = 0.015,
  ) {
    if (!this.ctx || !this.filter) return;
    const osc = this.ctx.createOscillator();
    const env = this.ctx.createGain();
    osc.type = type;
    osc.frequency.setValueAtTime(freq, startTime);

    env.gain.setValueAtTime(0.0001, startTime);
    env.gain.linearRampToValueAtTime(peakGain, startTime + attack);
    env.gain.exponentialRampToValueAtTime(0.0001, startTime + duration);

    osc.connect(env);
    env.connect(this.filter);
    osc.start(startTime);
    osc.stop(startTime + duration + 0.04);
  }

  /**
   * Cute crisp retro-98 / Nintendo-DS bubble pop-click sound whenever the user clicks.
   * `interactive=true` (buttons, tabs, links, rows) plays a slightly brighter pastel pop;
   * `interactive=false` (background/text clicks) plays a gentler soft retro tap.
   */
  public playClick(interactive = true) {
    const perfNow = performance.now();
    if (perfNow - this.lastClickMs < 35) return; // debounce rapid double triggers
    this.lastClickMs = perfNow;

    const ctx = this.ensureContext();
    if (!ctx || !this.sfxGain) return;
    if (ctx.state === 'suspended') {
      ctx.resume().catch(() => {});
    }

    const now = ctx.currentTime + 0.002;
    const baseStart = interactive ? (this.nightMode ? 740 : 880) : (this.nightMode ? 520 : 620);
    const basePeak = interactive ? (this.nightMode ? 1040 : 1240) : (this.nightMode ? 680 : 790);

    // Main cute bubble-pop tone
    const osc = ctx.createOscillator();
    const env = ctx.createGain();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(baseStart, now);
    osc.frequency.exponentialRampToValueAtTime(basePeak, now + 0.032);

    const amp = interactive ? 0.22 : 0.12;
    env.gain.setValueAtTime(0.0001, now);
    env.gain.linearRampToValueAtTime(amp, now + 0.004);
    env.gain.exponentialRampToValueAtTime(0.0001, now + (interactive ? 0.055 : 0.042));

    osc.connect(env);
    env.connect(this.sfxGain);
    osc.start(now);
    osc.stop(now + 0.065);

    // Subtle crisp tactile woodblock/keycap harmonic tick
    if (interactive) {
      const tick = ctx.createOscillator();
      const tickEnv = ctx.createGain();
      tick.type = 'triangle';
      tick.frequency.setValueAtTime(this.nightMode ? 1560 : 1860, now);
      tick.frequency.exponentialRampToValueAtTime(980, now + 0.018);

      tickEnv.gain.setValueAtTime(0.0001, now);
      tickEnv.gain.linearRampToValueAtTime(0.08, now + 0.002);
      tickEnv.gain.exponentialRampToValueAtTime(0.0001, now + 0.022);

      tick.connect(tickEnv);
      tickEnv.connect(this.sfxGain);
      tick.start(now);
      tick.stop(now + 0.028);
    }
  }

  public async playStartupChime(): Promise<boolean> {
    const ctx = this.ensureContext();
    if (!ctx) return false;
    if (ctx.state === 'suspended') {
      try {
        await ctx.resume();
      } catch {
        return false;
      }
    }
    if (ctx.state !== 'running') return false;

    if (this.bgmGain) {
      this.bgmGain.gain.cancelScheduledValues(ctx.currentTime);
      this.bgmGain.gain.setTargetAtTime(this.volume * 0.48, ctx.currentTime, 0.04);
    }

    const now = ctx.currentTime + 0.04;
    // Soft warm retro-98 welcome chord pad
    for (const n of ['F4', 'A4', 'C5', 'G5']) {
      const f = NOTE_FREQ[n];
      if (f) this.playTone(f, now, 1.55, 0.065, 'triangle', 0.08);
    }
    // Sparkling pastel kitty arpeggio
    const chimeNotes: Array<[string, number, number]> = [
      ['F5', 0.0, 0.42],
      ['A5', 0.12, 0.45],
      ['C6', 0.24, 0.5],
      ['E6', 0.36, 0.55],
      ['G6', 0.48, 0.65],
      ['F6', 0.64, 1.1],
    ];
    for (const [note, offset, dur] of chimeNotes) {
      const f = NOTE_FREQ[note];
      if (!f) continue;
      this.playTone(f, now + offset, dur, 0.15, 'sine', 0.01);
      this.playTone(f * 2, now + offset, dur * 0.55, 0.035, 'triangle', 0.008);
    }
    return true;
  }

  private scheduleStep() {
    if (!this.ctx || !this.isPlaying || this.ctx.state !== 'running') return;
    const now = this.ctx.currentTime + 0.02;
    const idx = this.stepIdx % MELODY_STEPS.length;

    // Bar downbeat chord + bass
    if (idx % 8 === 0) {
      const chord = BAR_CHORDS[Math.floor(idx / 8) % BAR_CHORDS.length];
      const bassFreq = NOTE_FREQ[chord.bass];
      if (bassFreq) {
        this.playTone(bassFreq, now, 1.15, 0.13, 'sine', 0.04);
      }
      for (const n of chord.notes) {
        const f = NOTE_FREQ[n];
        if (f) this.playTone(f, now, 2.25, 0.042, 'triangle', 0.12);
      }
    } else if (idx % 8 === 4) {
      const chord = BAR_CHORDS[Math.floor(idx / 8) % BAR_CHORDS.length];
      const bassFreq = NOTE_FREQ[chord.bass];
      if (bassFreq) {
        this.playTone(bassFreq * 1.5, now, 0.65, 0.06, 'sine', 0.03);
      }
    }

    // Musicbox lead note
    const noteName = MELODY_STEPS[idx];
    if (noteName && NOTE_FREQ[noteName]) {
      const f = NOTE_FREQ[noteName];
      this.playTone(f, now, 0.58, 0.115, 'sine', 0.01);
      this.playTone(f * 2, now, 0.24, 0.022, 'triangle', 0.006);
    }

    this.stepIdx = (idx + 1) % MELODY_STEPS.length;
  }

  public async start({ playChime = true }: { playChime?: boolean } = {}): Promise<boolean> {
    const ctx = this.ensureContext();
    if (!ctx) return false;
    if (ctx.state === 'suspended') {
      try {
        await ctx.resume();
      } catch {
        return false;
      }
    }
    if (ctx.state !== 'running') return false;

    if (this.bgmGain) {
      this.bgmGain.gain.cancelScheduledValues(ctx.currentTime);
      this.bgmGain.gain.setTargetAtTime(this.volume * 0.48, ctx.currentTime, 0.08);
    }

    if (this.isPlaying) return true;
    this.isPlaying = true;
    this.stepIdx = 0;

    const beginLoop = () => {
      if (!this.isPlaying) return;
      this.scheduleStep();
      if (this.loopTimer !== null) window.clearInterval(this.loopTimer);
      this.loopTimer = window.setInterval(() => this.scheduleStep(), 312);
    };

    if (playChime) {
      await this.playStartupChime();
      if (this.chimeTimeout !== null) window.clearTimeout(this.chimeTimeout);
      this.chimeTimeout = window.setTimeout(beginLoop, 1450);
    } else {
      beginLoop();
    }
    return true;
  }

  public stop() {
    this.isPlaying = false;
    if (this.chimeTimeout !== null) {
      window.clearTimeout(this.chimeTimeout);
      this.chimeTimeout = null;
    }
    if (this.loopTimer !== null) {
      window.clearInterval(this.loopTimer);
      this.loopTimer = null;
    }
    if (this.ctx && this.bgmGain) {
      this.bgmGain.gain.cancelScheduledValues(this.ctx.currentTime);
      this.bgmGain.gain.setTargetAtTime(0.0001, this.ctx.currentTime, 0.06);
    }
  }

  public setVolume(vol: number) {
    this.volume = Math.min(1, Math.max(0, vol));
    if (this.ctx) {
      if (this.bgmGain && this.isPlaying) {
        this.bgmGain.gain.setTargetAtTime(this.volume * 0.48, this.ctx.currentTime, 0.05);
      }
      if (this.sfxGain) {
        this.sfxGain.gain.setTargetAtTime(Math.max(0.12, this.volume * 0.72), this.ctx.currentTime, 0.05);
      }
    }
  }

  public setNightMode(isNight: boolean) {
    this.nightMode = isNight;
    if (this.ctx && this.filter) {
      this.filter.frequency.setTargetAtTime(isNight ? 1750 : 2900, this.ctx.currentTime, 0.25);
    }
  }
}

export const meowMusic = new MeowMusicEngine();
