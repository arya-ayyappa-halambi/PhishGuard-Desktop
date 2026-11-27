package com.phishguard.ui;

import javax.swing.*;
import java.awt.*;
import java.awt.geom.Path2D;
import java.awt.geom.RoundRectangle2D;

/**
 * High-performance, anti-aliased Java 2D vector icons replacing unicode emojis
 * across all buttons, status badges, and forensic telemetry readouts.
 */
public class VectorIcon implements Icon {

    public enum Type {
        SHIELD,
        CHECK,
        ALERT,
        CROSS,
        PLAY,
        STOP,
        PAUSE,
        CLIPBOARD,
        LIGHTNING,
        REFRESH,
        TRASH,
        DOWNLOAD
    }

    private final Type type;
    private final int size;
    private final Color color;

    public VectorIcon(Type type, int size, Color color) {
        this.type = type;
        this.size = size;
        this.color = color;
    }

    @Override
    public void paintIcon(Component c, Graphics g, int x, int y) {
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
        g2.setColor(color != null ? color : c.getForeground());
        g2.translate(x, y);

        float s = size;

        switch (type) {
            case SHIELD -> {
                // Vector Shield geometry
                Path2D.Float path = new Path2D.Float();
                path.moveTo(s * 0.5f, s * 0.1f);
                path.lineTo(s * 0.85f, s * 0.22f);
                path.lineTo(s * 0.85f, s * 0.55f);
                path.curveTo(s * 0.85f, s * 0.75f, s * 0.65f, s * 0.90f, s * 0.5f, s * 0.95f);
                path.curveTo(s * 0.35f, s * 0.90f, s * 0.15f, s * 0.75f, s * 0.15f, s * 0.55f);
                path.lineTo(s * 0.15f, s * 0.22f);
                path.closePath();
                g2.fill(path);
            }
            case CHECK -> {
                // Crisp Vector Checkmark
                g2.setStroke(new BasicStroke(s * 0.18f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                Path2D.Float path = new Path2D.Float();
                path.moveTo(s * 0.22f, s * 0.52f);
                path.lineTo(s * 0.44f, s * 0.76f);
                path.lineTo(s * 0.82f, s * 0.26f);
                g2.draw(path);
            }
            case ALERT -> {
                // Vector Warning Triangle with exclamation
                Path2D.Float path = new Path2D.Float();
                path.moveTo(s * 0.5f, s * 0.12f);
                path.lineTo(s * 0.9f, s * 0.86f);
                path.lineTo(s * 0.1f, s * 0.86f);
                path.closePath();
                g2.fill(path);

                g2.setColor(new Color(0x21, 0x25, 0x29));
                g2.setStroke(new BasicStroke(s * 0.12f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                g2.drawLine((int) (s * 0.5f), (int) (s * 0.38f), (int) (s * 0.5f), (int) (s * 0.62f));
                g2.fillOval((int) (s * 0.44f), (int) (s * 0.72f), (int) (s * 0.12f), (int) (s * 0.12f));
            }
            case CROSS -> {
                // Vector Cross
                g2.setStroke(new BasicStroke(s * 0.18f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                g2.drawLine((int) (s * 0.25f), (int) (s * 0.25f), (int) (s * 0.75f), (int) (s * 0.75f));
                g2.drawLine((int) (s * 0.75f), (int) (s * 0.25f), (int) (s * 0.25f), (int) (s * 0.75f));
            }
            case PLAY -> {
                // Vector Play Triangle
                Path2D.Float path = new Path2D.Float();
                path.moveTo(s * 0.25f, s * 0.18f);
                path.lineTo(s * 0.82f, s * 0.5f);
                path.lineTo(s * 0.25f, s * 0.82f);
                path.closePath();
                g2.fill(path);
            }
            case STOP -> {
                // Vector Square Stop
                g2.fill(new RoundRectangle2D.Float(s * 0.2f, s * 0.2f, s * 0.6f, s * 0.6f, s * 0.12f, s * 0.12f));
            }
            case PAUSE -> {
                // Vector Pause Bars
                g2.fill(new RoundRectangle2D.Float(s * 0.22f, s * 0.2f, s * 0.2f, s * 0.6f, s * 0.08f, s * 0.08f));
                g2.fill(new RoundRectangle2D.Float(s * 0.58f, s * 0.2f, s * 0.2f, s * 0.6f, s * 0.08f, s * 0.08f));
            }
            case CLIPBOARD -> {
                // Vector Clipboard icon
                g2.setStroke(new BasicStroke(s * 0.10f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                g2.drawRoundRect((int) (s * 0.2f), (int) (s * 0.22f), (int) (s * 0.6f), (int) (s * 0.68f), 4, 4);
                g2.fillRoundRect((int) (s * 0.35f), (int) (s * 0.12f), (int) (s * 0.3f), (int) (s * 0.16f), 2, 2);
            }
            case LIGHTNING -> {
                // Vector Bolt for 1-Click action
                Path2D.Float bolt = new Path2D.Float();
                bolt.moveTo(s * 0.55f, s * 0.1f);
                bolt.lineTo(s * 0.22f, s * 0.55f);
                bolt.lineTo(s * 0.48f, s * 0.55f);
                bolt.lineTo(s * 0.42f, s * 0.90f);
                bolt.lineTo(s * 0.78f, s * 0.45f);
                bolt.lineTo(s * 0.52f, s * 0.45f);
                bolt.closePath();
                g2.fill(bolt);
            }
            case REFRESH -> {
                // Circular arrow
                g2.setStroke(new BasicStroke(s * 0.12f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                g2.drawArc((int) (s * 0.18f), (int) (s * 0.18f), (int) (s * 0.64f), (int) (s * 0.64f), 40, 280);
                Path2D.Float arrow = new Path2D.Float();
                arrow.moveTo(s * 0.7f, s * 0.22f);
                arrow.lineTo(s * 0.88f, s * 0.22f);
                arrow.lineTo(s * 0.88f, s * 0.42f);
                arrow.closePath();
                g2.fill(arrow);
            }
            default -> {}
        }

        g2.dispose();
    }

    @Override
    public int getIconWidth() {
        return size;
    }

    @Override
    public int getIconHeight() {
        return size;
    }
}
