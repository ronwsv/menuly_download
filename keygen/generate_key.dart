/// Menuly PDV - Gerador de Chaves de Licenca
///
/// Uso:
///   dart run generate_key.dart            -> Gera 1 chave
///   dart run generate_key.dart 10         -> Gera 10 chaves
///   dart run generate_key.dart 10 keys.txt -> Gera 10 chaves e salva no arquivo

import 'dart:io';
import 'dart:math';

void main(List<String> args) {
  final quantidade = args.isNotEmpty ? int.tryParse(args[0]) ?? 1 : 1;
  final arquivo = args.length > 1 ? args[1] : null;

  final chaves = <String>[];

  print('');
  print('====================================');
  print(' Menuly PDV - Gerador de Chaves');
  print('====================================');
  print('');

  for (var i = 0; i < quantidade; i++) {
    final chave = _gerarChave();
    chaves.add(chave);
    print('  ${i + 1}. $chave');
  }

  print('');
  print('Total: $quantidade chave(s) gerada(s).');

  if (arquivo != null) {
    final content = StringBuffer();
    content.writeln('# Chaves de Licenca Menuly PDV');
    content.writeln('# Gerado em: ${DateTime.now().toIso8601String()}');
    content.writeln('# Cada chave permite 3 instalacoes');
    content.writeln('#');
    for (final chave in chaves) {
      content.writeln(chave);
    }
    File(arquivo).writeAsStringSync(content.toString());
    print('Salvo em: $arquivo');
  }

  print('');
}

String _gerarChave() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  // Excluidos: I, O, 0, 1 (evitar confusao visual)
  final random = Random.secure();
  final parts = <String>[];

  for (var p = 0; p < 4; p++) {
    final buffer = StringBuffer();
    for (var c = 0; c < 4; c++) {
      buffer.write(chars[random.nextInt(chars.length)]);
    }
    parts.add(buffer.toString());
  }

  return parts.join('-');
}
