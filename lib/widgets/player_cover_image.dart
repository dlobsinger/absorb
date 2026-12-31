import 'package:flutter/material.dart';

/// Keeps the decoded cover visible while the lifted player re-resolves the
/// same image in its new context. A different cover or account starts empty.
class PlayerCoverImage extends StatefulWidget {
  const PlayerCoverImage({
    required super.key,
    required this.provider,
    required this.fit,
    required this.placeholder,
    required this.onLoaded,
  });

  final ImageProvider provider;
  final BoxFit fit;
  final Widget placeholder;
  final VoidCallback onLoaded;

  @override
  State<PlayerCoverImage> createState() => _PlayerCoverImageState();
}

class _PlayerCoverImageState extends State<PlayerCoverImage> {
  bool _hasFrame = false;

  @override
  Widget build(BuildContext context) => Image(
    image: widget.provider,
    fit: widget.fit,
    gaplessPlayback: true,
    frameBuilder: (_, child, frame, _) {
      // Flutter resets the frame number during an asynchronous key lookup,
      // even when gaplessPlayback retains the previous pixels.
      if (frame != null) {
        _hasFrame = true;
        widget.onLoaded();
      }
      return _hasFrame ? child : widget.placeholder;
    },
    errorBuilder: (_, _, _) => widget.placeholder,
  );
}
